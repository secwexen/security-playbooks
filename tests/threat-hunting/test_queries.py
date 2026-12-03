"""Tests for threat hunting query files."""

from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
QUERY_ROOT = PROJECT_ROOT / "threat-hunting" / "queries"

QUERY_DIRECTORIES = {
    "kql": QUERY_ROOT / "kql",
    "spl": QUERY_ROOT / "spl",
    "elastic": QUERY_ROOT / "elastic",
}


@pytest.mark.parametrize(
    "query_dir",
    QUERY_DIRECTORIES.values(),
)
def test_query_directory_exists(query_dir: Path) -> None:
    """Verify that each query directory exists."""
    assert query_dir.is_dir()


@pytest.mark.parametrize(
    "query_dir",
    QUERY_DIRECTORIES.values(),
)
def test_query_files_exist(query_dir: Path) -> None:
    """Verify that each platform has query files."""
    query_files = list(query_dir.iterdir())

    assert query_files, f"No query files found in {query_dir}"


@pytest.mark.parametrize(
    "query_dir",
    QUERY_DIRECTORIES.values(),
)
def test_query_files_are_not_empty(query_dir: Path) -> None:
    """Verify that query files contain content."""
    query_files = [path for path in query_dir.iterdir() if path.is_file()]

    for query_file in query_files:
        assert query_file.stat().st_size > 0, f"Empty query file: {query_file}"


def test_expected_query_files_exist() -> None:
    """Verify that all expected hunting queries exist."""
    expected_files = [
        QUERY_DIRECTORIES["kql"] / "credential-access.kql",
        QUERY_DIRECTORIES["kql"] / "lateral-movement.kql",
        QUERY_DIRECTORIES["kql"] / "malware-hunting.kql",
        QUERY_DIRECTORIES["kql"] / "persistence.kql",
        QUERY_DIRECTORIES["kql"] / "ransomware-hunting.kql",
        QUERY_DIRECTORIES["kql"] / "suspicious-login.kql",
        QUERY_DIRECTORIES["spl"] / "privilege-escalation.spl",
        QUERY_DIRECTORIES["spl"] / "ransomware-behavior.spl",
        QUERY_DIRECTORIES["spl"] / "suspicious-process.spl",
        (QUERY_DIRECTORIES["elastic"] / "authentication-hunting.json"),
        QUERY_DIRECTORIES["elastic"] / "network-hunting.json",
        QUERY_DIRECTORIES["elastic"] / "process-hunting.json",
    ]

    for query_file in expected_files:
        assert query_file.is_file(), f"Missing query file: {query_file}"
