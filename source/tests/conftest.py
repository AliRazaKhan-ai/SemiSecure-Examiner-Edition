"""Shared fixtures for the Flask backend test suite."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
import os

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
# Tests construct services and may mint evidence: never borrow live project state.
if (os.environ.get("SEMISURE_ISOLATED_TEST_ROOT") != str(_PROJECT_ROOT)
        or not (_PROJECT_ROOT / ".isolated-project.json").is_file()):
    raise pytest.UsageError("Run venv/bin/python scripts/testing/run_isolated_suite.py; direct full-suite execution is unsafe")


@pytest.fixture
def app(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator:
    """Create an isolated Flask test application."""
    monkeypatch.setenv("SEMISURE_ENV", "test")
    monkeypatch.setenv(
        "SEMISURE_DATA_DIR",
        str(tmp_path / "data"),
    )
    monkeypatch.setenv(
        "SEMISURE_RUNTIME_DIR",
        str(tmp_path / "runtime"),
    )

    from app.factory import create_app

    application = create_app(
        {
            "TESTING": True,
        }
    )

    yield application


@pytest.fixture
def client(app):
    """Create a Flask test client."""
    return app.test_client()
