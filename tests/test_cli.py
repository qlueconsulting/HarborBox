"""Tests for the standalone `site` CLI (`scripts/site-cli.py`)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from harborbox.security import generate_api_token, hash_linux_password, hash_panel_password
from harborbox.system import SystemManager

ROOT_DIR = Path(__file__).resolve().parent.parent


def _load_cli_module():
    spec = importlib.util.spec_from_file_location("site_cli", ROOT_DIR / "scripts" / "site-cli.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _TestClientBridge:
    """Routes CliClient requests to FastAPI TestClient in memory."""

    def __init__(self, test_client: TestClient, token: str) -> None:
        self.tc = test_client
        self.token = token

    def request(self, method: str, path: str, body: dict | None = None) -> dict:
        headers = {"Authorization": f"Bearer {self.token}"}
        res = self.tc.request(method, path, headers=headers, json=body)
        if res.status_code >= 400:
            raise RuntimeError(f"HTTP {res.status_code}: {res.json().get('detail')}")
        return res.json()


def test_site_cli_end_to_end(app, settings, capsys):
    cli_mod = _load_cli_module()
    db = app.state.db
    sys_mgr = SystemManager(settings)

    bob = db.create_user(
        username="bob",
        role="user",
        password_hash=hash_panel_password("BobPassword1!"),
        linux_password_hash=hash_linux_password("BobPassword1!", dry_run=True),
        api_token=generate_api_token(),
    )
    sys_mgr.ensure_linux_user(bob)
    site = db.create_site(bob["id"], "webapp", port=8100, mode="static")
    sys_mgr.apply_site_change(db, site)

    tc = TestClient(app)
    bridge = _TestClientBridge(tc, bob["api_token"])

    assert cli_mod.run_cli(["list"], client=bridge) == 0
    out = capsys.readouterr().out
    assert "webapp" in out
    assert "8100" in out

    assert cli_mod.run_cli(["config", "webapp", "--mode", "app", "--cmd", "node server.js"], client=bridge) == 0
    out = capsys.readouterr().out
    assert "mode=app" in out

    assert cli_mod.run_cli(["env", "set", "webapp", "FOO=bar"], client=bridge) == 0
    assert cli_mod.run_cli(["env", "list", "webapp"], client=bridge) == 0
    out = capsys.readouterr().out
    assert "PORT=8100" in out
    assert "FOO=bar" in out

    assert cli_mod.run_cli(["restart", "webapp"], client=bridge) == 0
    assert cli_mod.run_cli(["logs", "webapp", "-n", "20"], client=bridge) == 0

    # Verify token loading from ~/.harborbox-token
    with patch.object(Path, "home", return_value=settings.home_dir / "bob"):
        loaded = cli_mod.CliClient(base_url="http://127.0.0.1:8000")
        assert loaded.token == bob["api_token"]

    # Check available ports
    assert cli_mod.run_cli(["ports"], client=bridge) == 0
    out = capsys.readouterr().out
    assert "8100-8110" in out
    assert "8101" in out

    # Create a new static site with auto port (8101)
    assert cli_mod.run_cli(["create", "blog", "--spa"], client=bridge) == 0
    out = capsys.readouterr().out
    assert "blog" in out
    assert "port=8101" in out

    # Create an app site on explicit port 8104
    assert (
        cli_mod.run_cli(
            ["create", "myapi", "--port", "8104", "--mode", "app", "--cmd", "node api.js"],
            client=bridge,
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "myapi" in out
    assert "port=8104" in out

    # Reassign port via config --port
    assert cli_mod.run_cli(["config", "myapi", "--port", "8106"], client=bridge) == 0
    out = capsys.readouterr().out
    assert "port=8106" in out
    assert 8104 in db.available_ports()

    # Delete site and confirm port released
    assert cli_mod.run_cli(["delete", "myapi"], client=bridge) == 0
    out = capsys.readouterr().out
    assert "8106" in out
    assert 8106 in db.available_ports()

    # Domain CLI commands via mocked OPNsenseManager
    from harborbox.opnsense import (
        KEY_ACME_ACCOUNT_UUID,
        KEY_ACME_VALIDATION_UUID,
        KEY_BACKEND_HOST,
        KEY_FRONTEND_UUID,
        OpnsenseClient,
    )
    from tests.test_opnsense import FakeOpnsense

    fake = FakeOpnsense()
    settings.opnsense_url = "https://opnsense.local"
    settings.opnsense_api_key = "k"
    settings.opnsense_api_secret = "s"
    db.set_app_settings(
        {
            KEY_BACKEND_HOST: "192.168.1.50",
            KEY_FRONTEND_UUID: "fe-https-1",
            KEY_ACME_ACCOUNT_UUID: "acct-1",
            KEY_ACME_VALIDATION_UUID: "val-http-1",
        }
    )
    app.state.opnsense._client_factory = lambda cfg: OpnsenseClient(cfg, transport=fake.transport())
    app.state.opnsense._verifier = lambda domain, timeout=10, fallback_host="": {
        "active": True,
        "http_status": 200,
        "cert_not_after": "2027-08-01T00:00:00Z",
        "detail": "Verified HTTPS (HTTP 200).",
    }

    assert cli_mod.run_cli(["domain", "add", "blog", "blog.apps.example.com"], client=bridge) == 0
    out = capsys.readouterr().out
    assert "status=active" in out
    assert "cert=wildcard" in out

    assert cli_mod.run_cli(["domain", "list", "blog"], client=bridge) == 0
    out = capsys.readouterr().out
    assert "blog.apps.example.com" in out

    assert cli_mod.run_cli(["domain", "verify", "blog", "blog.apps.example.com"], client=bridge) == 0
    out = capsys.readouterr().out
    assert "status=active" in out

    assert cli_mod.run_cli(["domain", "remove", "blog", "blog.apps.example.com"], client=bridge) == 0
    out = capsys.readouterr().out
    assert "Removed domain blog.apps.example.com" in out
