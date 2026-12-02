"""Unit tests for validators, hashing, and SQLite CRUD."""

from __future__ import annotations

import pytest

from harborbox.db import Database
from harborbox.security import (
    ValidationError,
    generate_api_token,
    hash_linux_password,
    hash_panel_password,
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
