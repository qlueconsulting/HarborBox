"""Unit tests for validators, hashing, and SQLite CRUD."""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives import serialization

from harborbox.db import Database
from harborbox.security import (
    ValidationError,
    generate_api_token,
    generate_ssh_keypair,
    hash_linux_password,
    hash_panel_password,
    validate_domain,
    validate_env_key,
    validate_port,
    validate_rel_subpath,
    validate_site_name,
    validate_ssh_public_key,
    validate_start_command,
    validate_username,
    verify_panel_password,
)


def test_password_hashing():
    pw = "SuperSecret!99"
    hashed = hash_panel_password(pw)
    assert verify_panel_password(pw, hashed) is True
    assert verify_panel_password("wrong-pw", hashed) is False

    linux_hash = hash_linux_password(pw, dry_run=True)
    assert linux_hash.startswith("$6$")


def test_validators(settings):
    assert validate_username("Alice_01") == "alice_01"
    with pytest.raises(ValidationError):
        validate_username("root")
    with pytest.raises(ValidationError):
        validate_username("1bad")

    assert validate_site_name("My-Site_1") == "my-site_1"
    with pytest.raises(ValidationError):
        validate_site_name("../escape")

    valid_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@laptop"
    assert validate_ssh_public_key(valid_key) == valid_key
    with pytest.raises(ValidationError):
        validate_ssh_public_key("ssh-ed25519 bad\nnewline")
    with pytest.raises(ValidationError):
        validate_ssh_public_key("unknown-type AAAA")

    assert validate_rel_subpath("dist/client") == "dist/client"
    assert validate_rel_subpath("") == "."
    with pytest.raises(ValidationError):
        validate_rel_subpath("../../etc/passwd")
    with pytest.raises(ValidationError):
        validate_rel_subpath("/abs/path")

    assert validate_port(8105, settings) == 8105
    with pytest.raises(ValidationError):
        validate_port(9999, settings)

    assert validate_env_key("NODE_ENV") == "NODE_ENV"
    with pytest.raises(ValidationError):
        validate_env_key("PORT")
    with pytest.raises(ValidationError):
        validate_env_key("1INVALID")

    with pytest.raises(ValidationError):
        validate_start_command("", "app")
    assert validate_start_command("node index.js", "app") == "node index.js"


def test_db_users_sites_and_port_allocation(settings):
    db = Database(settings.db_path, settings)
    db.init_schema()

    u1 = db.create_user(
        username="alice",
        role="user",
        password_hash=hash_panel_password("AlicePass123"),
        linux_password_hash=hash_linux_password("AlicePass123", dry_run=True),
        api_token=generate_api_token(),
    )
    u2 = db.create_user(
        username="bob",
        role="user",
        password_hash=hash_panel_password("BobPass123"),
        linux_password_hash=hash_linux_password("BobPass123", dry_run=True),
        api_token=generate_api_token(),
    )
    assert u1["linux_uid"] == 2000
    assert u2["linux_uid"] == 2001

    s1 = db.create_site(user_id=u1["id"], name="blog")
    s2 = db.create_site(user_id=u1["id"], name="api", mode="app", start_command="node server.js")
    s3 = db.create_site(user_id=u2["id"], name="blog")
    assert [s1["port"], s2["port"], s3["port"]] == [8100, 8101, 8102]

    # Duplicate port should fail cleanly
    with pytest.raises(ValidationError):
        db.create_site(user_id=u2["id"], name="clash", port=8100)

    # Duplicate site name for same user should fail
    with pytest.raises(ValidationError):
        db.create_site(user_id=u1["id"], name="blog")

    # available_ports reflects remaining free ports
    avail = db.available_ports()
    assert avail == list(range(8103, 8111))

    # Moving port via update_site_config (and keeping same port)
    moved = db.update_site_config(
        s1["id"],
        mode="static",
        start_command="",
        static_dir="public",
        work_dir=".",
        spa_fallback=False,
        auto_start=True,
        port=8105,
    )
    assert moved["port"] == 8105
    assert 8100 in db.available_ports()
    assert 8105 not in db.available_ports()

    same_port = db.update_site_config(
        s1["id"],
        mode="static",
        start_command="",
        static_dir="dist",
        work_dir=".",
        spa_fallback=True,
        auto_start=True,
        port=8105,
    )
    assert same_port["port"] == 8105
    assert same_port["static_dir"] == "dist"

    # Reject moving to a port already used by another site
    with pytest.raises(ValidationError):
        db.update_site_config(
            s1["id"],
            mode="static",
            start_command="",
            static_dir="dist",
            work_dir=".",
            spa_fallback=True,
            auto_start=True,
            port=8101,
        )

    # Port exhaustion raises ValidationError
    for idx, free_port in enumerate(db.available_ports()):
        db.create_site(user_id=u2["id"], name=f"extra-{idx}", port=free_port)
    assert db.available_ports() == []
    with pytest.raises(ValidationError):
        db.next_available_port()


def test_ssh_keypair_generation():
    ed = generate_ssh_keypair("ed25519", comment="alice@harborbox")
    assert ed["key_type"] == "ed25519"
    assert ed["public_key"].startswith("ssh-ed25519 ")
    assert ed["public_key"].endswith(" alice@harborbox")
    assert "BEGIN OPENSSH PRIVATE KEY" in ed["private_key"]
    assert ed["fingerprint"].startswith("SHA256:")
    assert validate_ssh_public_key(ed["public_key"]) == ed["public_key"]

    loaded_ed = serialization.load_ssh_private_key(ed["private_key"].encode("utf-8"), password=None)
    assert loaded_ed.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    ).decode("utf-8") == ed["public_key"].rsplit(" ", 1)[0]

    rsa_kp = generate_ssh_keypair("rsa", comment="deploy", passphrase="KeyPassword!99")
    assert rsa_kp["key_type"] == "rsa"
    assert rsa_kp["public_key"].startswith("ssh-rsa ")
    assert rsa_kp["fingerprint"].startswith("SHA256:")
    assert validate_ssh_public_key(rsa_kp["public_key"]) == rsa_kp["public_key"]

    with pytest.raises((TypeError, ValueError)):
        serialization.load_ssh_private_key(rsa_kp["private_key"].encode("utf-8"), password=None)
    loaded_rsa = serialization.load_ssh_private_key(
        rsa_kp["private_key"].encode("utf-8"), password=b"KeyPassword!99"
    )
    assert loaded_rsa.key_size == 4096

    with pytest.raises(ValidationError):
        generate_ssh_keypair("dsa")
    with pytest.raises(ValidationError):
        generate_ssh_keypair("ed25519", passphrase="bad\x00pass")


def test_validate_domain_and_site_domains_db(settings):
    assert validate_domain("App.Example.COM.") == "app.example.com"
    for bad in ("", "localhost", "192.168.1.1", "https://app.example.com", "*.example.com", "singlelabel", "app.example.com:443", "bad_name.example.com", "host.123"):
        with pytest.raises(ValidationError):
            validate_domain(bad)

    with pytest.raises(ValidationError):
        validate_domain("router.example.com", blocked_domains={"router.example.com"})
    with pytest.raises(ValidationError):
        validate_domain("sub.admin.example.com", blocked_domains={"*.admin.example.com"})
    assert validate_domain("app.example.com", blocked_domains={"*.admin.example.com"}) == "app.example.com"

    db = Database(settings.db_path, settings)
    db.init_schema()
    db.set_app_settings({"k1": "v1"})
    assert db.get_app_settings()["k1"] == "v1"
    db.set_app_settings({"k1": "v2"})
    assert db.get_app_settings()["k1"] == "v2"

    u = db.create_user("duser", "user", hash_panel_password("Pass1234!"), hash_linux_password("Pass1234!", dry_run=True), generate_api_token())
    s = db.create_site(u["id"], "home", port=8100, mode="static")
    d1 = db.create_site_domain(s["id"], "app.example.com")
    assert d1["status"] == "pending"
    with pytest.raises(ValidationError):
        db.create_site_domain(s["id"], "app.example.com")

    updated = db.update_site_domain(d1["id"], status="active", cert_ref_id="ref-1", status_detail="ok")
    assert updated["status"] == "active"
    assert db.count_domains_using_cert_ref("ref-1") == 1
    assert db.count_domains_using_cert_ref("ref-1", exclude_domain_id=d1["id"]) == 0
    db.delete_site_domain(d1["id"])
    assert db.list_domains_for_site(s["id"]) == []
