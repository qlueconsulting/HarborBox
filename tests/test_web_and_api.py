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


def test_user_self_service_sites_and_ports(app, settings):
    import json

    admin_client = TestClient(app)
    res = admin_client.post(
        "/login",
        data={"username": "admin", "password": "AdminPassword123!"},
        follow_redirects=True,
    )
    assert res.status_code == 200

    users_page = admin_client.get("/admin/users")
    admin_csrf = _extract_csrf(users_page.text)

    # Admin creates alice with initial SSH key and NO pre-created sites, plus bob
    for uname, key_comment in (("alice", "alice@laptop"), ("bob", "bob@laptop")):
        r = admin_client.post(
            "/admin/users/create",
            data={
                "csrf_token": admin_csrf,
                "username": uname,
                "role": "user",
                "password": f"{uname.capitalize()}Pass123!",
                "ssh_public_key": f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl {key_comment}",
            },
            follow_redirects=True,
        )
        assert r.status_code == 200

    alice = app.state.db.get_user_by_username("alice")
    bob = app.state.db.get_user_by_username("bob")
    assert alice is not None and bob is not None
    assert app.state.db.list_sites(user_id=alice["id"]) == []

    # Alice logs in and sees Create New Site form and available ports
    alice_client = TestClient(app)
    r = alice_client.post(
        "/login",
        data={"username": "alice", "password": "AlicePass123!"},
        follow_redirects=True,
    )
    assert r.status_code == 200
    assert "Create New Site" in r.text
    assert "Available ports:" in r.text
    alice_csrf = _extract_csrf(r.text)

    # Bad CSRF on /sites/create -> 403
    assert (
        alice_client.post(
            "/sites/create",
            data={"csrf_token": "tampered", "name": "nope", "mode": "static"},
        ).status_code
        == 403
    )

    # Alice creates first site on explicit port 8103 (static with SPA)
    r_site1 = alice_client.post(
        "/sites/create",
        data={
            "csrf_token": alice_csrf,
            "auto_start_present": "1",
            "name": "docs",
            "port": "8103",
            "mode": "static",
            "static_dir": "public",
            "spa_fallback": "on",
        },
        follow_redirects=True,
    )
    assert r_site1.status_code == 200
    assert "Assigned Port: <code>8103</code>" in r_site1.text
    caddy_text = settings.caddy_file.read_text(encoding="utf-8")
    assert ":8103 {" in caddy_text
    assert "try_files {path} /index.html" in caddy_text

    # Alice creates second site with auto-assigned port (8100) in app mode
    r_site2 = alice_client.post(
        "/sites/create",
        data={
            "csrf_token": alice_csrf,
            "auto_start_present": "1",
            "name": "backend",
            "port": "",
            "mode": "app",
            "work_dir": ".",
            "start_command": "node server.js",
            "auto_start": "on",
        },
        follow_redirects=True,
    )
    assert r_site2.status_code == 200
    assert "Assigned Port: <code>8100</code>" in r_site2.text

    alice_sites = {s["name"]: s for s in app.state.db.list_sites(user_id=alice["id"])}
    assert set(alice_sites.keys()) == {"docs", "backend"}
    docs_site = alice_sites["docs"]
    backend_site = alice_sites["backend"]
    assert (settings.supervisor_dir / f"site_{backend_site['id']}.conf").is_file()
    env_payload = json.loads((settings.env_dir / f"site_{backend_site['id']}.json").read_text(encoding="utf-8"))
    assert env_payload["env"]["PORT"] == "8100"

    # Alice moves 'docs' from 8103 -> 8107 via /sites/{id}/config
    docs_detail = alice_client.get(f"/sites/{docs_site['id']}")
    assert docs_detail.status_code == 200
    docs_csrf = _extract_csrf(docs_detail.text)
    r_move = alice_client.post(
        f"/sites/{docs_site['id']}/config",
        data={
            "csrf_token": docs_csrf,
            "port": "8107",
            "mode": "static",
            "static_dir": "public",
            "work_dir": ".",
            "spa_fallback": "on",
        },
        follow_redirects=True,
    )
    assert r_move.status_code == 200
    assert "Assigned Port: <code>8107</code>" in r_move.text
    caddy_text = settings.caddy_file.read_text(encoding="utf-8")
    assert ":8107 {" in caddy_text
    assert ":8103 {" not in caddy_text
    assert 8103 in app.state.db.available_ports()

    # Bob logs in; creates a site on 8105 and cannot steal Alice's ports or edit/delete Alice's sites
    bob_client = TestClient(app)
    bob_dash = bob_client.post(
        "/login",
        data={"username": "bob", "password": "BobPass123!"},
        follow_redirects=True,
    )
    assert bob_dash.status_code == 200
    assert "docs" not in bob_dash.text
    bob_csrf = _extract_csrf(bob_dash.text)

    # Bob cannot access admin pages
    assert bob_client.get("/admin/users").status_code == 403
    assert bob_client.get("/admin/sites").status_code == 403

    # Bob cannot create a site on Alice's port 8100
    r_clash = bob_client.post(
        "/sites/create",
        data={"csrf_token": bob_csrf, "name": "bobsite", "port": "8100", "mode": "static"},
        follow_redirects=True,
    )
    assert r_clash.status_code == 200
    assert "already assigned" in r_clash.text

    # Bob cannot create a site on an out-of-range port
    r_oor = bob_client.post(
        "/sites/create",
        data={"csrf_token": bob_csrf, "name": "bobsite", "port": "9999", "mode": "static"},
        follow_redirects=True,
    )
    assert r_oor.status_code == 200
    assert "outside the configured range" in r_oor.text

    # Bob creates his own site on 8105
    r_bob_site = bob_client.post(
        "/sites/create",
        data={"csrf_token": bob_csrf, "name": "bobweb", "port": "8105", "mode": "static"},
        follow_redirects=True,
    )
    assert r_bob_site.status_code == 200
    assert "Assigned Port: <code>8105</code>" in r_bob_site.text

    # Bob cannot edit or delete Alice's site
    assert (
        bob_client.post(
            f"/sites/{docs_site['id']}/config",
            data={"csrf_token": bob_csrf, "mode": "static", "static_dir": "public"},
        ).status_code
        == 403
    )
    assert (
        bob_client.post(
            f"/sites/{docs_site['id']}/delete",
            data={"csrf_token": bob_csrf},
        ).status_code
        == 403
    )

    # Bad CSRF on /sites/{id}/delete -> 403
    assert (
        alice_client.post(
            f"/sites/{docs_site['id']}/delete",
            data={"csrf_token": "tampered"},
        ).status_code
        == 403
    )

    # Alice deletes her 'docs' site -> port 8107 freed and removed from Caddyfile
    r_del = alice_client.post(
        f"/sites/{docs_site['id']}/delete",
        data={"csrf_token": docs_csrf},
        follow_redirects=True,
    )
    assert r_del.status_code == 200
    assert "Removed site" in r_del.text
    assert app.state.db.get_site_by_id(docs_site["id"]) is None
    assert 8107 in app.state.db.available_ports()
    assert ":8107 {" not in settings.caddy_file.read_text(encoding="utf-8")

    # Bearer API v1: ports, create, config with port, delete
    alice_headers = {"Authorization": f"Bearer {alice['api_token']}"}
    bob_headers = {"Authorization": f"Bearer {bob['api_token']}"}

    ports_res = alice_client.get("/api/v1/ports", headers=alice_headers)
    assert ports_res.status_code == 200
    ports_json = ports_res.json()
    assert 8107 in ports_json["available_ports"]
    assert 8100 not in ports_json["available_ports"]
    assert 8105 not in ports_json["available_ports"]
    assert "bob" not in ports_res.text and "bobweb" not in ports_res.text

    # API create conflict on Bob's port 8105 -> 400
    api_clash = alice_client.post(
        "/api/v1/sites",
        headers=alice_headers,
        json={"name": "apiapp", "port": 8105, "mode": "static"},
    )
    assert api_clash.status_code == 400

    # API create on 8104 -> 201
    api_create = alice_client.post(
        "/api/v1/sites",
        headers=alice_headers,
        json={"name": "apiapp", "port": 8104, "mode": "app", "start_command": "node index.js"},
    )
    assert api_create.status_code == 201
    assert api_create.json()["port"] == 8104
    assert api_create.json()["mode"] == "app"

    # API patch port 8104 -> 8108
    api_patch = alice_client.patch(
        "/api/v1/sites/apiapp/config",
        headers=alice_headers,
        json={"port": 8108},
    )
    assert api_patch.status_code == 200
    assert api_patch.json()["port"] == 8108
    assert 8104 in app.state.db.available_ports()

    # Bob cannot delete Alice's site via API (404)
    assert alice_client.delete("/api/v1/sites/apiapp", headers=bob_headers).status_code == 404

    # Alice deletes via API (200) -> port 8108 freed
    api_del = alice_client.delete("/api/v1/sites/apiapp", headers=alice_headers)
    assert api_del.status_code == 200
    assert api_del.json()["deleted"] is True
    assert api_del.json()["port"] == 8108
    assert 8108 in app.state.db.available_ports()


def test_port_change_preserves_uploaded_files_and_surfaces_reload_errors(app, settings):
    from unittest.mock import patch

    admin_client = TestClient(app)
    admin_client.post(
        "/login",
        data={"username": "admin", "password": "AdminPassword123!"},
        follow_redirects=True,
    )
    users_page = admin_client.get("/admin/users")
    admin_csrf = _extract_csrf(users_page.text)
    admin_client.post(
        "/admin/users/create",
        data={"csrf_token": admin_csrf, "username": "carol", "role": "user", "password": "CarolPass123!"},
        follow_redirects=True,
    )

    carol_client = TestClient(app)
    dash = carol_client.post(
        "/login",
        data={"username": "carol", "password": "CarolPass123!"},
        follow_redirects=True,
    )
    csrf = _extract_csrf(dash.text)

    # Create static site on 8100 and write custom uploaded HTML
    carol_client.post(
        "/sites/create",
        data={"csrf_token": csrf, "name": "landing", "port": "8100", "mode": "static", "static_dir": "public"},
        follow_redirects=True,
    )
    site = app.state.db.get_site_by_user_and_name(app.state.db.get_user_by_username("carol")["id"], "landing")
    assert site is not None
    uploaded_index = settings.home_dir / "carol" / "sites" / "landing" / "public" / "index.html"
    uploaded_index.write_text("<h1>My Uploaded Site</h1>", encoding="utf-8")

    # Change port 8100 -> 8106
    detail = carol_client.get(f"/sites/{site['id']}")
    site_csrf = _extract_csrf(detail.text)
    move_res = carol_client.post(
        f"/sites/{site['id']}/config",
        data={"csrf_token": site_csrf, "port": "8106", "mode": "static", "static_dir": "public"},
        follow_redirects=True,
    )
    assert move_res.status_code == 200
    assert "now serving on port 8106" in move_res.text
    assert uploaded_index.read_text(encoding="utf-8") == "<h1>My Uploaded Site</h1>"
    caddy_text = settings.caddy_file.read_text(encoding="utf-8")
    assert ":8106 {" in caddy_text
    assert ":8100 {" not in caddy_text

    # Reload failure surfaces as flash-err instead of silent success or 500
    with patch.object(app.state.sys, "reload_caddy", side_effect=RuntimeError("caddy reload failed")):
        err_res = carol_client.post(
            f"/sites/{site['id']}/config",
            data={"csrf_token": site_csrf, "port": "8109", "mode": "static", "static_dir": "public"},
            follow_redirects=True,
        )
    assert err_res.status_code == 200
    assert "flash-err" in err_res.text
    assert "caddy reload failed" in err_res.text


def test_admin_and_user_opnsense_domain_workflow(app, settings):
    from harborbox.opnsense import OpnsenseClient
    from test_opnsense import FakeOpnsense

    fake = FakeOpnsense()
    settings.opnsense_url = "https://opnsense.local"
    settings.opnsense_api_key = "test-key"
    settings.opnsense_api_secret = "test-secret"
    app.state.opnsense._client_factory = lambda cfg: OpnsenseClient(cfg, transport=fake.transport())
    app.state.opnsense._verifier = lambda domain, timeout=10, fallback_host="": {
        "active": True,
        "http_status": 200,
        "cert_not_after": "2027-08-01T00:00:00Z",
        "detail": "Verified HTTPS (HTTP 200).",
    }
    # Run async provisioning synchronously inside test to avoid thread timing flakiness
    app.state.opnsense.provision_domain_async = app.state.opnsense.provision_domain_sync

    admin_client = TestClient(app)
    admin_client.post("/login", data={"username": "admin", "password": "AdminPassword123!"}, follow_redirects=True)
    guide = admin_client.get("/admin/proxy-guide")
    assert guide.status_code == 200
    admin_csrf = _extract_csrf(guide.text)

    # Test Connection & Load Options discovers frontend & ACME objects
    test_res = admin_client.post("/admin/opnsense/test", data={"csrf_token": admin_csrf})
    assert test_res.status_code == 200
    assert "Connected to OPNsense." in test_res.text
    assert "HTTPS_Public" in test_res.text

    # Save OPNsense settings
    save_res = admin_client.post(
        "/admin/opnsense/settings",
        data={
            "csrf_token": admin_csrf,
            "backend_host": "192.168.1.50",
            "haproxy_frontend_uuid": "fe-https-1",
            "acme_account_uuid": "acct-1",
            "acme_validation_uuid": "val-http-1",
            "acme_automation_uuid": "auto-reload-1",
            "blocked_domains": "forbidden.example.com",
        },
        follow_redirects=True,
    )
    assert save_res.status_code == 200
    assert "Saved OPNsense" in save_res.text

    # Create user 'dana' and site
    users_page = admin_client.get("/admin/users")
    u_csrf = _extract_csrf(users_page.text)
    admin_client.post(
        "/admin/users/create",
        data={"csrf_token": u_csrf, "username": "dana", "role": "user", "password": "DanaPassword1!"},
        follow_redirects=True,
    )
    dana = app.state.db.get_user_by_username("dana")
    dana_client = TestClient(app)
    dash = dana_client.post("/login", data={"username": "dana", "password": "DanaPassword1!"}, follow_redirects=True)
    dana_csrf = _extract_csrf(dash.text)

    # Non-admin must receive 403 on admin OPNsense endpoints
    assert dana_client.post("/admin/opnsense/test", data={"csrf_token": dana_csrf}).status_code == 403
    assert dana_client.post("/admin/opnsense/settings", data={"csrf_token": dana_csrf}).status_code == 403

    # Dana creates a static site on 8100
    dana_client.post("/sites/create", data={"csrf_token": dana_csrf, "name": "portal", "port": "8100", "mode": "static"}, follow_redirects=True)
    site = app.state.db.get_site_by_user_and_name(dana["id"], "portal")
    detail = dana_client.get(f"/sites/{site['id']}")
    site_csrf = _extract_csrf(detail.text)

    # Blocked domain rejected cleanly
    blocked_res = dana_client.post(
        f"/sites/{site['id']}/domains/add",
        data={"csrf_token": site_csrf, "domain": "forbidden.example.com"},
        follow_redirects=True,
    )
    assert "blocked" in blocked_res.text

    # Dana attaches a custom domain (triggers ACME + HAProxy + verify)
    add_res = dana_client.post(
        f"/sites/{site['id']}/domains/add",
        data={"csrf_token": site_csrf, "domain": "dana.custom.org"},
        follow_redirects=True,
    )
    assert add_res.status_code == 200
    assert "dana.custom.org" in add_res.text
    dom = app.state.db.get_domain_by_name("dana.custom.org")
    assert dom is not None
    assert dom["status"] == "active"
    assert dom["cert_mode"] == "acme"

    # Changing site port automatically updates HAProxy Real Server port
    move_res = dana_client.post(
        f"/sites/{site['id']}/config",
        data={"csrf_token": site_csrf, "port": "8104", "mode": "static", "static_dir": "public"},
        follow_redirects=True,
    )
    assert move_res.status_code == 200
    assert fake.servers[dom["haproxy_server_uuid"]]["port"] == "8104"

    # Bearer API v1 domain list / add / verify / remove
    headers = {"Authorization": f"Bearer {dana['api_token']}"}
    api_list = dana_client.get("/api/v1/sites/portal/domains", headers=headers)
    assert api_list.status_code == 200
    assert len(api_list.json()["domains"]) == 1

    api_add = dana_client.post(
        "/api/v1/sites/portal/domains",
        headers=headers,
        json={"domain": "shop.apps.example.com", "wait": True},
    )
    assert api_add.status_code == 201
    assert api_add.json()["cert_mode"] == "wildcard"
    assert api_add.json()["status"] == "active"

    # Deleting the site cleans up ALL attached domains from OPNsense
    del_res = dana_client.post(f"/sites/{site['id']}/delete", data={"csrf_token": site_csrf}, follow_redirects=True)
    assert del_res.status_code == 200
    assert app.state.db.list_all_domains() == []
    assert fake.servers == {}
    assert fake.acme_certs == {}


def test_domain_creation_on_user_dashboard_and_admin_pages(app, settings):
    from harborbox.opnsense import (
        KEY_ACME_ACCOUNT_UUID,
        KEY_ACME_AUTOMATION_UUID,
        KEY_ACME_VALIDATION_UUID,
        KEY_BACKEND_HOST,
        KEY_BLOCKED_DOMAINS,
        KEY_FRONTEND_UUID,
        OpnsenseClient,
    )
    from test_opnsense import FakeOpnsense

    fake = FakeOpnsense()
    settings.opnsense_url = "https://opnsense.local"
    settings.opnsense_api_key = "test-key"
    settings.opnsense_api_secret = "test-secret"
    app.state.db.set_app_settings(
        {
            KEY_BACKEND_HOST: "192.168.1.50",
            KEY_FRONTEND_UUID: "fe-https-1",
            KEY_ACME_ACCOUNT_UUID: "acct-1",
            KEY_ACME_VALIDATION_UUID: "val-http-1",
            KEY_ACME_AUTOMATION_UUID: "auto-reload-1",
            KEY_BLOCKED_DOMAINS: "blocked.example.com",
        }
    )
    app.state.opnsense._client_factory = lambda cfg: OpnsenseClient(cfg, transport=fake.transport())
    app.state.opnsense._verifier = lambda domain, timeout=10, fallback_host="": {
        "active": True,
        "http_status": 200,
        "cert_not_after": "2027-08-01T00:00:00Z",
        "detail": "Verified HTTPS (HTTP 200).",
    }
    app.state.opnsense.provision_domain_async = app.state.opnsense.provision_domain_sync

    # Admin login and create two users
    admin_client = TestClient(app)
    admin_client.post("/login", data={"username": "admin", "password": "AdminPassword123!"}, follow_redirects=True)
    users_page = admin_client.get("/admin/users")
    admin_csrf = _extract_csrf(users_page.text)
    for uname in ("erin", "frank"):
        admin_client.post(
            "/admin/users/create",
            data={"csrf_token": admin_csrf, "username": uname, "role": "user", "password": f"{uname.capitalize()}Pass123!"},
            follow_redirects=True,
        )
    erin = app.state.db.get_user_by_username("erin")
    frank = app.state.db.get_user_by_username("frank")

    # Erin logs in and sees the dashboard domain creation card & initial domain field
    erin_client = TestClient(app)
    erin_dash = erin_client.post("/login", data={"username": "erin", "password": "ErinPass123!"}, follow_redirects=True)
    assert "Custom Domains (OPNsense Reverse Proxy)" in erin_dash.text
    assert 'name="domain"' in erin_dash.text
    erin_csrf = _extract_csrf(erin_dash.text)

    # Creating a site with a blocked domain must NOT leave an orphan site behind
    bad_create = erin_client.post(
        "/sites/create",
        data={
            "csrf_token": erin_csrf,
            "name": "orphancheck",
            "port": "8100",
            "mode": "static",
            "domain": "blocked.example.com",
        },
        follow_redirects=True,
    )
    assert "blocked" in bad_create.text
    assert app.state.db.get_site_by_user_and_name(erin["id"], "orphancheck") is None

    # User creates site with valid initial domain via POST /sites/create
    ok_create = erin_client.post(
        "/sites/create",
        data={
            "csrf_token": erin_csrf,
            "name": "erinsite",
            "port": "8100",
            "mode": "static",
            "domain": "erin.apps.example.com",
        },
        follow_redirects=True,
    )
    assert ok_create.status_code == 200
    assert "erin.apps.example.com" in ok_create.text
    erin_site = app.state.db.get_site_by_user_and_name(erin["id"], "erinsite")
    assert erin_site is not None
    d1 = app.state.db.get_domain_by_name("erin.apps.example.com")
    assert d1 is not None and d1["status"] == "active" and d1["cert_mode"] == "wildcard"

    # User adds a second domain directly from Dashboard (POST /domains/add)
    add2 = erin_client.post(
        "/domains/add",
        data={
            "csrf_token": erin_csrf,
            "site_id": str(erin_site["id"]),
            "domain": "erin2.apps.example.com",
            "next_url": "/",
        },
        follow_redirects=True,
    )
    assert add2.status_code == 200
    assert "erin2.apps.example.com" in add2.text
    assert app.state.db.get_domain_by_name("erin2.apps.example.com") is not None

    # Open-redirect protection on next_url
    redir_res = erin_client.post(
        "/domains/add",
        data={
            "csrf_token": erin_csrf,
            "site_id": str(erin_site["id"]),
            "domain": "erin3.apps.example.com",
            "next_url": "https://evil.example",
        },
        follow_redirects=False,
    )
    assert redir_res.status_code == 303
    assert redir_res.headers["location"] == "/"

    # Frank cannot add a domain to Erin's site (403)
    frank_client = TestClient(app)
    frank_dash = frank_client.post("/login", data={"username": "frank", "password": "FrankPass123!"}, follow_redirects=True)
    frank_csrf = _extract_csrf(frank_dash.text)
    assert (
        frank_client.post(
            "/domains/add",
            data={
                "csrf_token": frank_csrf,
                "site_id": str(erin_site["id"]),
                "domain": "hijack.apps.example.com",
                "next_url": "/",
            },
        ).status_code
        == 403
    )

    # Admin creates a site for Frank with an initial domain via /admin/sites/create
    admin_sites = admin_client.get("/admin/sites")
    assert "Provision Domain / Subdomain (OPNsense Reverse Proxy)" in admin_sites.text
    admin_sites_csrf = _extract_csrf(admin_sites.text)
    admin_create = admin_client.post(
        "/admin/sites/create",
        data={
            "csrf_token": admin_sites_csrf,
            "user_id": str(frank["id"]),
            "name": "franksite",
            "port": "8102",
            "mode": "static",
            "domain": "frank.apps.example.com",
        },
        follow_redirects=True,
    )
    assert admin_create.status_code == 200
    assert "frank.apps.example.com" in admin_create.text
    frank_site = app.state.db.get_site_by_user_and_name(frank["id"], "franksite")
    assert frank_site is not None

    # Admin provisions a domain from /admin/sites (next_url=/admin/sites)
    admin_add_sites = admin_client.post(
        "/domains/add",
        data={
            "csrf_token": admin_sites_csrf,
            "site_id": str(frank_site["id"]),
            "domain": "frank-api.apps.example.com",
            "next_url": "/admin/sites",
        },
        follow_redirects=False,
    )
    assert admin_add_sites.status_code == 303
    assert admin_add_sites.headers["location"] == "/admin/sites"

    # Admin provisions, verifies, and removes a domain from /admin/proxy-guide
    guide = admin_client.get("/admin/proxy-guide")
    assert "Create / Provision Domain (OPNsense Reverse Proxy)" in guide.text
    guide_csrf = _extract_csrf(guide.text)
    add_guide = admin_client.post(
        "/domains/add",
        data={
            "csrf_token": guide_csrf,
            "site_id": str(frank_site["id"]),
            "domain": "frank-guide.apps.example.com",
            "next_url": "/admin/proxy-guide",
        },
        follow_redirects=False,
    )
    assert add_guide.status_code == 303
    assert add_guide.headers["location"] == "/admin/proxy-guide"
    d_guide = app.state.db.get_domain_by_name("frank-guide.apps.example.com")
    assert d_guide is not None

    ver_guide = admin_client.post(
        f"/sites/{frank_site['id']}/domains/{d_guide['id']}/verify",
        data={"csrf_token": guide_csrf, "next_url": "/admin/proxy-guide"},
        follow_redirects=False,
    )
    assert ver_guide.status_code == 303
    assert ver_guide.headers["location"] == "/admin/proxy-guide"

    rm_guide = admin_client.post(
        f"/sites/{frank_site['id']}/domains/{d_guide['id']}/delete",
        data={"csrf_token": guide_csrf, "next_url": "/admin/proxy-guide"},
        follow_redirects=False,
    )
    assert rm_guide.status_code == 303
    assert rm_guide.headers["location"] == "/admin/proxy-guide"
    assert app.state.db.get_domain_by_name("frank-guide.apps.example.com") is None
