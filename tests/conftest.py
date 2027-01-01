"""Pytest fixtures for HarborBox."""

from __future__ import annotations

from pathlib import Path
import sys

import pytest

TESTS_DIR = Path(__file__).resolve().parent
ROOT_DIR = TESTS_DIR.parent
PANEL_DIR = ROOT_DIR / "panel"
if str(PANEL_DIR) not in sys.path:
    sys.path.insert(0, str(PANEL_DIR))
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from harborbox.app import create_app  # noqa: E402
from harborbox.config import Settings  # noqa: E402


@pytest.fixture()
def settings(tmp_path: Path) -> Settings:
    return Settings(
        data_dir=tmp_path / "data",
        home_dir=tmp_path / "home",
        port_range_start=8100,
        port_range_end=8110,
        ssh_port=2222,
        public_host="test.internal.lan",
        admin_user="admin",
        admin_password="AdminPassword123!",
        cookie_secure=False,
        dry_run=True,
        session_secret="test-session-secret-0123456789",
    )


@pytest.fixture()
def app(settings: Settings):
    return create_app(settings=settings, bootstrap_on_start=True)
