"""Tests for threat hunting hypothesis documentation."""

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
HYPOTHESIS_ROOT = PROJECT_ROOT / "threat-hunting" / "hypotheses"


def test_hypotheses_directory_exists() -> None:
    """Verify that the hypotheses directory exists."""
    assert HYPOTHESIS_ROOT.is_dir()


def test_hypothesis_files_exist() -> None:
    """Verify that hypothesis Markdown files exist."""
    hypothesis_files = list(HYPOTHESIS_ROOT.rglob("*.md"))

    assert hypothesis_files, "No hypothesis documentation found"


def test_hypothesis_files_are_not_empty() -> None:
    """Verify that hypothesis files contain content."""
    hypothesis_files = list(HYPOTHESIS_ROOT.rglob("*.md"))

    for hypothesis_file in hypothesis_files:
        assert hypothesis_file.stat().st_size > 0, f"Empty: {hypothesis_file}"
