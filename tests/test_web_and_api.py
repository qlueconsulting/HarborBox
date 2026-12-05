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


def test_admin_ssh_key_generator_and_delete(app, settings):
    admin_client = TestClient(app)
    res = admin_client.post(
        "/login",
        data={"username": "admin", "password": "AdminPassword123!"},
        follow_redirects=True,
    )
    assert res.status_code == 200

    users_page = admin_client.get("/admin/users")
    assert users_page.status_code == 200
    assert "SSH Key Generator" in users_page.text
    csrf = _extract_csrf(users_page.text)

    # Create a target user
    create_res = admin_client.post(
        "/admin/users/create",
        data={
            "csrf_token": csrf,
            "username": "bob",
            "role": "user",
            "password": "BobPassword1!",
            "ssh_public_key": "",
        },
        follow_redirects=True,
    )
    assert create_res.status_code == 200
    bob = app.state.db.get_user_by_username("bob")
    assert bob is not None

    # Invalid/missing CSRF must fail with 403
    bad_csrf = admin_client.post(
        "/admin/ssh-keys/generate",
        data={"csrf_token": "invalid", "user_id": str(bob["id"]), "label": "laptop", "key_type": "ed25519"},
    )
    assert bad_csrf.status_code == 403

    # Generate keypair assigned to bob
    gen_res = admin_client.post(
        "/admin/ssh-keys/generate",
        data={
            "csrf_token": csrf,
            "user_id": str(bob["id"]),
            "label": "laptop",
            "key_type": "ed25519",
            "passphrase": "",
        },
    )
    assert gen_res.status_code == 200
    assert gen_res.headers.get("cache-control") == "no-store"
    assert "Generated SSH Keypair (Shown Once)" in gen_res.text
    assert "BEGIN OPENSSH PRIVATE KEY" in gen_res.text
    assert "ssh-ed25519 " in gen_res.text
    assert "SHA256:" in gen_res.text

    bob_keys = app.state.db.list_ssh_keys_for_user(bob["id"])
    assert len(bob_keys) == 1
    assert bob_keys[0]["label"] == "laptop"
    assert bob_keys[0]["public_key"].startswith("ssh-ed25519 ")
    assert "PRIVATE KEY" not in bob_keys[0]["public_key"]

    auth_keys_path = settings.home_dir / "bob" / ".ssh" / "authorized_keys"
    assert auth_keys_path.is_file()
    auth_text = auth_keys_path.read_text(encoding="utf-8")
    assert bob_keys[0]["public_key"] in auth_text
    assert "PRIVATE KEY" not in auth_text

    # Generate an unassigned keypair (should not write to DB)
    unassigned_res = admin_client.post(
        "/admin/ssh-keys/generate",
        data={
            "csrf_token": csrf,
            "user_id": "",
            "label": "staging",
            "key_type": "ed25519",
            "passphrase": "SecretPassphrase1!",
        },
    )
    assert unassigned_res.status_code == 200
    assert "BEGIN OPENSSH PRIVATE KEY" in unassigned_res.text
    assert "Use in Create User Form" in unassigned_res.text
    assert len(app.state.db.list_ssh_keys_for_user(bob["id"])) == 1

    # Non-admin user must receive 403 on generator & delete routes
    bob_client = TestClient(app)
    bob_login = bob_client.post(
        "/login",
        data={"username": "bob", "password": "BobPassword1!"},
        follow_redirects=True,
    )
    assert bob_login.status_code == 200
    bob_account = bob_client.get("/account")
    bob_csrf = _extract_csrf(bob_account.text)

    assert (
        bob_client.post(
            "/admin/ssh-keys/generate",
            data={"csrf_token": bob_csrf, "user_id": str(bob["id"]), "label": "hack", "key_type": "ed25519"},
        ).status_code
        == 403
    )
    assert (
        bob_client.post(
            f"/admin/users/{bob['id']}/ssh-keys/{bob_keys[0]['id']}/delete",
            data={"csrf_token": bob_csrf},
        ).status_code
        == 403
    )

    # Admin can remove bob's SSH key and sync authorized_keys
    del_res = admin_client.post(
        f"/admin/users/{bob['id']}/ssh-keys/{bob_keys[0]['id']}/delete",
        data={"csrf_token": csrf},
        follow_redirects=True,
    )
    assert del_res.status_code == 200
    assert "Removed SSH key" in del_res.text
    assert app.state.db.list_ssh_keys_for_user(bob["id"]) == []
    assert auth_keys_path.read_text(encoding="utf-8").strip() == ""
