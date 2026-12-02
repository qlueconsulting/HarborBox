"""Integration tests for FastAPI Web UI, RBAC, CSRF, and Bearer REST API."""

from __future__ import annotations

import re

from fastapi.testclient import TestClient


def _extract_csrf(html: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert m, "CSRF token not found in HTML"
    return m.group(1)


def test_healthz_and_auth_redirect(app):
    client = TestClient(app)
    res = client.get("/healthz")
    assert res.status_code == 200
    assert res.json() == {"status": "ok"}

    res_dash = client.get("/", follow_redirects=False)
    assert res_dash.status_code in (303, 307)
    assert "/login" in res_dash.headers["location"]


def test_admin_workflow_rbac_and_user_self_service(app, settings):
    admin_client = TestClient(app)

    # Admin login
    res = admin_client.post(
        "/login",
        data={"username": "admin", "password": "AdminPassword123!"},
        follow_redirects=True,
    )
    assert res.status_code == 200
    assert "Dashboard" in res.text

    # Create user 'alice'
    users_page = admin_client.get("/admin/users")
    assert users_page.status_code == 200
    csrf = _extract_csrf(users_page.text)

    res = admin_client.post(
        "/admin/users/create",
        data={
            "csrf_token": csrf,
            "username": "alice",
            "role": "user",
            "password": "AlicePassword1!",
            "ssh_public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@laptop",
        },
        follow_redirects=True,
    )
    assert res.status_code == 200
    assert "alice" in res.text

    alice = app.state.db.get_user_by_username("alice")
    assert alice is not None

    # Create two sites for alice
    sites_page = admin_client.get("/admin/sites")
    csrf = _extract_csrf(sites_page.text)
    for site_name in ("portfolio", "api"):
        r = admin_client.post(
            "/admin/sites/create",
            data={
                "csrf_token": csrf,
                "user_id": str(alice["id"]),
                "name": site_name,
                "port": "",
                "mode": "static",
                "static_dir": "public",
            },
            follow_redirects=True,
        )
        assert r.status_code == 200
        assert site_name in r.text

    alice_sites = app.state.db.list_sites(user_id=alice["id"])
    assert len(alice_sites) == 2
    assert {s["port"] for s in alice_sites} == {8100, 8101}

    # Verify OPNsense proxy guide renders both ports
    guide = admin_client.get("/admin/proxy-guide")
    assert guide.status_code == 200
    assert ":8100" in guide.text and ":8101" in guide.text

    # Log in as alice in a separate client
    alice_client = TestClient(app)
    r = alice_client.post(
        "/login",
        data={"username": "alice", "password": "AlicePassword1!"},
        follow_redirects=True,
    )
    assert r.status_code == 200
    assert "portfolio" in r.text

    # Alice must get 403 on admin routes
    assert alice_client.get("/admin/users").status_code == 403
    assert alice_client.get("/admin/sites").status_code == 403

    # Alice can update her own site config (static -> app)
    site_id = alice_sites[0]["id"]
    detail = alice_client.get(f"/sites/{site_id}")
    assert detail.status_code == 200
    alice_csrf = _extract_csrf(detail.text)

    # Bad CSRF must fail with 403
    bad_csrf_res = alice_client.post(
        f"/sites/{site_id}/config",
        data={"csrf_token": "tampered", "mode": "app", "start_command": "node index.js"},
    )
    assert bad_csrf_res.status_code == 403

    ok_cfg = alice_client.post(
        f"/sites/{site_id}/config",
        data={
            "csrf_token": alice_csrf,
            "mode": "app",
            "start_command": "node index.js",
            "static_dir": "public",
            "work_dir": ".",
            "auto_start": "on",
        },
        follow_redirects=True,
    )
    assert ok_cfg.status_code == 200
    assert (settings.supervisor_dir / f"site_{site_id}.conf").exists()

    # Alice can set env var and add SSH key via self-service
    env_res = alice_client.post(
        f"/sites/{site_id}/env/set",
        data={"csrf_token": alice_csrf, "key": "API_KEY", "value": "secret-val"},
        follow_redirects=True,
    )
    assert env_res.status_code == 200
    assert "API_KEY" in env_res.text

    # Alice API v1 Bearer endpoints
    headers = {"Authorization": f"Bearer {alice['api_token']}"}
    api_list = alice_client.get("/api/v1/sites", headers=headers)
    assert api_list.status_code == 200
    assert len(api_list.json()["sites"]) == 2

    # Unauthenticated API call -> 401
    assert alice_client.get("/api/v1/sites").status_code == 401

    # Patch config via API
    patch_res = alice_client.patch(
        "/api/v1/sites/api/config",
        headers=headers,
        json={"mode": "app", "start_command": "uvicorn main:app --host 0.0.0.0 --port $PORT"},
    )
    assert patch_res.status_code == 200
    assert patch_res.json()["mode"] == "app"

    # Put/delete env via API
    put_env = alice_client.put(
        "/api/v1/sites/api/env/APP_ENV", headers=headers, json={"value": "staging"}
    )
    assert put_env.status_code == 200
    assert put_env.json()["env"]["APP_ENV"] == "staging"

    # Reject setting PORT via API
    bad_env = alice_client.put(
        "/api/v1/sites/api/env/PORT", headers=headers, json={"value": "9000"}
    )
    assert bad_env.status_code == 400
