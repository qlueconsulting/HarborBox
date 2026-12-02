"""Tests for Caddyfile, Supervisor INI, bootstrap idempotency, and launcher env."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

from harborbox.bootstrap import run_bootstrap
from harborbox.db import Database
from harborbox.security import generate_api_token, hash_linux_password, hash_panel_password
from harborbox.system import SystemManager

ROOT_DIR = Path(__file__).resolve().parent.parent


def _load_launcher_module():
    spec = importlib.util.spec_from_file_location(
        "harborbox_launch", ROOT_DIR / "scripts" / "harborbox-launch.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_bootstrap_idempotency_and_configs(settings):
    run_bootstrap(settings)
    # Running twice should not create duplicate admins or fail
    run_bootstrap(settings)

    db = Database(settings.db_path, settings)
    assert db.count_admins() == 1
    admin = db.get_user_by_username("admin")
    assert admin is not None
    assert (settings.home_dir / "admin" / ".harborbox-token").read_text(encoding="utf-8").strip() == admin["api_token"]

    # Empty Caddyfile still has global auto_https off & admin block
    caddy_text = settings.caddy_file.read_text(encoding="utf-8")
    assert "auto_https off" in caddy_text
    assert "admin localhost:2019" in caddy_text

    # Add user + 2 sites (1 static SPA, 1 app)
    sys_mgr = SystemManager(settings)
    alice = db.create_user(
        username="alice",
        role="user",
        password_hash=hash_panel_password("AlicePass123"),
        linux_password_hash=hash_linux_password("AlicePass123", dry_run=True),
        api_token=generate_api_token(),
    )
    sys_mgr.ensure_linux_user(alice)
    key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@test"
    db.add_ssh_key(alice["id"], "laptop", key)
    sys_mgr.sync_ssh_keys(alice, db.list_ssh_keys_for_user(alice["id"]))
    assert key in (settings.home_dir / "alice" / ".ssh" / "authorized_keys").read_text(encoding="utf-8")

    s_static = db.create_site(alice["id"], "spa", port=8100, mode="static", spa_fallback=True)
    s_app = db.create_site(alice["id"], "api", port=8101, mode="app", start_command="node server.js")
    db.set_site_env(s_app["id"], {"NODE_ENV": "production"})
    s_app = db.get_site_by_id(s_app["id"])

    sys_mgr.sync_all_configs(db, reload_services=False)

    caddy_text = settings.caddy_file.read_text(encoding="utf-8")
    assert ":8100 {" in caddy_text
    assert "try_files {path} /index.html" in caddy_text
    assert ":8101" not in caddy_text

    sup_conf = (settings.supervisor_dir / f"site_{s_app['id']}.conf").read_text(encoding="utf-8")
    assert "[program:site_alice_api]" in sup_conf
    assert "stopasgroup=true" in sup_conf
    assert "killasgroup=true" in sup_conf
    assert "user=alice" in sup_conf
    assert f"command=/usr/local/bin/harborbox-launch {s_app['id']}" in sup_conf

    env_json = json.loads((settings.env_dir / f"site_{s_app['id']}.json").read_text(encoding="utf-8"))
    assert env_json["env"]["PORT"] == "8101"
    assert env_json["env"]["NODE_ENV"] == "production"

    # Verify launcher loads env JSON and user .env without allowing .env to override PORT
    work_dir = Path(env_json["work_dir"])
    (work_dir / ".env").write_text('PORT=9999\nCUSTOM_FLAG="hello"\n', encoding="utf-8")
    launcher = _load_launcher_module()
    loaded_wd, loaded_cmd, loaded_env = launcher.build_launch_spec(
        s_app["id"], data_dir=settings.data_dir, base_env={"PATH": "/usr/bin"}
    )
    assert loaded_wd == work_dir
    assert loaded_cmd == "node server.js"
    assert loaded_env["PORT"] == "8101"
    assert loaded_env["CUSTOM_FLAG"] == "hello"
    assert loaded_env["NODE_ENV"] == "production"

    # Switching app -> static removes supervisor conf and adds :8101 to Caddyfile
    updated_app = db.update_site_config(
        s_app["id"],
        mode="static",
        start_command="node server.js",
        static_dir="public",
        work_dir=".",
        spa_fallback=False,
        auto_start=True,
    )
    sys_mgr.apply_site_change(db, updated_app, prev_mode="app")
    assert not (settings.supervisor_dir / f"site_{s_app['id']}.conf").exists()
    assert ":8101 {" in settings.caddy_file.read_text(encoding="utf-8")
