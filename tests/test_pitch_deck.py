from pathlib import Path

from scripts.validate_pitch_deck import validate_pitch_deck


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]


def test_pitch_deck_has_expected_slides_and_local_assets() -> None:
    assert validate_pitch_deck(REPOSITORY_ROOT / "pitch") == []
