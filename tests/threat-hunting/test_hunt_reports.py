"""Tests for threat hunting report documentation."""

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
REPORT_ROOT = PROJECT_ROOT / "threat-hunting" / "hunt-reports"


def test_hunt_reports_directory_exists() -> None:
    """Verify that the hunt reports directory exists."""
    assert REPORT_ROOT.is_dir()


def test_hunt_report_template_exists() -> None:
    """Verify that the hunt report template exists."""
    template = REPORT_ROOT / "hunt-report-template.md"

    assert template.is_file()
    assert template.stat().st_size > 0


def test_hunt_report_template_has_required_sections() -> None:
    """Verify required sections in the report template."""
    template = REPORT_ROOT / "hunt-report-template.md"
    content = template.read_text(encoding="utf-8")

    required_sections = [
        "Investigation Objective",
        "Threat Hunting Hypothesis",
        "Hunting Queries",
        "Findings and Evidence",
        "Conclusion",
    ]

    for section in required_sections:
        assert section.lower() in content.lower(), f"Missing: {section}"
