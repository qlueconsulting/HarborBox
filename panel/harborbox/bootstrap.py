"""Container startup bootstrapper: initializes DB, seeds admin, reconciles OS users & configs."""

from __future__ import annotations

import logging
import secrets
import sys

from .config import Settings
from .db import Database
from .security import (
    generate_api_token,
    hash_linux_password,
    hash_panel_password,
    validate_username,
)
from .system import SystemManager

logging.basicConfig(
    level=logging.INFO,
    format="[harborbox-bootstrap] %(levelname)s: %(message)s",
)
log = logging.getLogger("harborbox.bootstrap")


def run_bootstrap(settings: Settings | None = None) -> None:
    cfg = settings or Settings.from_env()
    sys_mgr = SystemManager(cfg)
    sys_mgr.ensure_directories()
    cfg.resolve_session_secret()

    db = Database(cfg.db_path, cfg)
    db.init_schema()

    if db.count_admins() == 0:
        admin_username = validate_username(cfg.admin_user)
        raw_pw = cfg.admin_password.strip()
        generated = False
        if not raw_pw:
            raw_pw = secrets.token_urlsafe(14)
            generated = True
        elif len(raw_pw) < 8:
            log.warning("ADMIN_PASSWORD is shorter than 8 chars; generating a secure random password instead.")
            raw_pw = secrets.token_urlsafe(14)
            generated = True

        panel_hash = hash_panel_password(raw_pw)
        linux_hash = hash_linux_password(raw_pw, dry_run=cfg.dry_run)
        token = generate_api_token()
        db.create_user(
            username=admin_username,
            role="admin",
            password_hash=panel_hash,
            linux_password_hash=linux_hash,
            api_token=token,
        )
        if generated:
            log.warning("=============================================================")
            log.warning("Initial admin account created: username=%s password=%s", admin_username, raw_pw)
            log.warning("Change this password immediately after logging in.")
            log.warning("=============================================================")
        else:
            log.info("Initial admin account '%s' created.", admin_username)

    users = db.list_users()
    for user in users:
        sys_mgr.ensure_linux_user(user)
        keys = db.list_ssh_keys_for_user(int(user["id"]))
        sys_mgr.sync_ssh_keys(user, keys)

    sys_mgr.sync_all_configs(db, reload_services=False)
    log.info("Reconciled %d user(s) and %d site(s).", len(users), len(db.list_sites()))


def main() -> int:
    run_bootstrap()
    return 0


if __name__ == "__main__":
    sys.exit(main())
