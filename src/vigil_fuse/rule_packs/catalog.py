from __future__ import annotations

from importlib.resources import files
from pathlib import Path

from .loader import (
    MAX_PACK_BYTES,
    PackLoadError,
    _load_bundled_rule_pack_bytes,
    load_rule_pack_file,
)
from .model import RulePack

_BUNDLED_PACKS = {"esp-idf-core": "esp_idf_core.toml"}


def bundled_rule_pack_ids() -> tuple[str, ...]:
    return tuple(sorted(_BUNDLED_PACKS))


def load_bundled_rule_pack(pack_id: str) -> RulePack:
    """Load a packaged FUSE rule pack by its explicit short catalog ID."""
    filename = _BUNDLED_PACKS.get(pack_id)
    if filename is None:
        raise PackLoadError(f"unknown bundled rule pack: {pack_id}")
    resource = files("vigil_fuse.rule_packs").joinpath("packs", filename)
    with resource.open("rb") as stream:
        data = stream.read(MAX_PACK_BYTES + 1)
    return _load_bundled_rule_pack_bytes(data)


def load_rule_pack_spec(spec: str | Path) -> RulePack:
    """Resolve an explicit local pack path or `builtin:<catalog-id>` selector."""
    value = str(spec)
    if value.startswith("builtin:"):
        return load_bundled_rule_pack(value.removeprefix("builtin:"))
    return load_rule_pack_file(spec)


def load_rule_packs(specs: tuple[str | Path, ...]) -> tuple[RulePack, ...]:
    if len(specs) > 8:
        raise PackLoadError("at most 8 rule packs may be loaded per scan")
    packs = tuple(load_rule_pack_spec(spec) for spec in specs)
    identifiers = [pack.pack_id for pack in packs]
    if len(set(identifiers)) != len(identifiers):
        raise PackLoadError("duplicate pack ID among selected rule packs")
    return tuple(sorted(packs, key=lambda pack: pack.pack_id))
