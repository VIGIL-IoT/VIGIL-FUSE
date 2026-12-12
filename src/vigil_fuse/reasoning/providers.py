"""Replaceable, non-authoritative reasoning provider contracts."""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any, Callable, Protocol

from .config import ReasoningConfig
from .ollama import Ollama
from .review_protocol import REVIEW_SCHEMA, REVIEW_SYSTEM


@dataclass(frozen=True)
class ProviderMetadata:
    provider: str
    model: str
    model_digest: str | None
    configuration: dict[str, Any]

    def to_dict(self, reviewed_at: str) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "model": self.model,
            "model_digest": self.model_digest,
            "configuration": self.configuration,
            "reviewed_at": reviewed_at,
        }


class ReasoningProvider(Protocol):
    @property
    def metadata(self) -> ProviderMetadata: ...

    def review(self, packet: dict[str, Any]) -> bytes: ...


class OllamaReasoningProvider:
    """Loopback-only provider adapter. It never downloads or loads a model explicitly."""

    def __init__(
        self,
        config: ReasoningConfig,
        client: Ollama | None = None,
        *,
        seed: int | None = None,
    ) -> None:
        if seed is not None and (type(seed) is not int or not 0 <= seed <= 2**31 - 1):
            raise ValueError("seed must be an integer in 0..2147483647")
        self.config = config
        self._client = client or Ollama(config)
        self.seed = seed

    @property
    def metadata(self) -> ProviderMetadata:
        configuration: dict[str, Any] = {
            "context_tokens": self.config.context_tokens,
            "temperature": self.config.temperature,
            "keep_alive": self.config.keep_alive,
            "connection_timeout": self.config.connection_timeout,
            "generation_timeout": self.config.generation_timeout,
        }
        if self.seed is not None:
            configuration["seed"] = self.seed
        return ProviderMetadata(
            provider="ollama",
            model=self.config.model,
            model_digest=None,
            configuration=configuration,
        )

    def review(self, packet: dict[str, Any]) -> bytes:
        return self._client.generate_structured(
            packet,
            system=REVIEW_SYSTEM,
            schema=REVIEW_SCHEMA,
            seed=self.seed,
        )


class MockReasoningProvider:
    """Deterministic provider for tests and protocol demonstrations only."""

    def __init__(
        self,
        responses: list[
            dict[str, Any] | bytes | Callable[[dict[str, Any]], dict[str, Any] | bytes]
        ],
    ) -> None:
        self._responses = list(responses)
        self.requests: list[dict[str, Any]] = []
        self._metadata = ProviderMetadata(
            provider="mock",
            model="deterministic-mock",
            model_digest=None,
            configuration={"inference": False},
        )

    @property
    def metadata(self) -> ProviderMetadata:
        return self._metadata

    def review(self, packet: dict[str, Any]) -> bytes:
        self.requests.append(json.loads(json.dumps(packet, ensure_ascii=False)))
        if not self._responses:
            raise ValueError("Mock provider has no recorded response")
        response = self._responses.pop(0)
        if callable(response):
            response = response(packet)
        if isinstance(response, bytes):
            return response
        return json.dumps(response, ensure_ascii=False, allow_nan=False).encode("utf-8")
