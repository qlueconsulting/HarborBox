"""SQLite database layer for HarborBox."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Iterator

from .config import Settings
from .security import ValidationError


SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL CHECK(role IN ('admin', 'user')),
    linux_uid INTEGER NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    linux_password_hash TEXT NOT NULL,
    api_token TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ssh_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    label TEXT NOT NULL,
    public_key TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    port INTEGER NOT NULL UNIQUE,
    mode TEXT NOT NULL CHECK(mode IN ('static', 'app')),
    start_command TEXT NOT NULL DEFAULT '',
    static_dir TEXT NOT NULL DEFAULT 'public',
    work_dir TEXT NOT NULL DEFAULT '.',
    spa_fallback INTEGER NOT NULL DEFAULT 0,
    auto_start INTEGER NOT NULL DEFAULT 1,
    env_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    UNIQUE(user_id, name)
);

CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS site_domains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    domain TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'provisioning', 'active', 'error')),
    status_detail TEXT NOT NULL DEFAULT '',
    cert_mode TEXT NOT NULL DEFAULT 'acme' CHECK(cert_mode IN ('wildcard', 'acme')),
    acme_cert_uuid TEXT NOT NULL DEFAULT '',
    cert_ref_id TEXT NOT NULL DEFAULT '',
    haproxy_server_uuid TEXT NOT NULL DEFAULT '',
    haproxy_backend_uuid TEXT NOT NULL DEFAULT '',
    haproxy_acl_uuid TEXT NOT NULL DEFAULT '',
    haproxy_action_uuid TEXT NOT NULL DEFAULT '',
    last_verified_at TEXT NOT NULL DEFAULT '',
    last_http_status INTEGER,
    cert_not_after TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _row_to_dict(row: sqlite3.Row | None) -> dict | None:
    if row is None:
        return None
    d = dict(row)
    if "env_json" in d:
        try:
            d["env"] = json.loads(d["env_json"] or "{}")
        except json.JSONDecodeError:
            d["env"] = {}
    return d


class Database:
    """Thread-safe per-call SQLite wrapper with WAL mode and foreign keys."""

    def __init__(self, db_path: Path, settings: Settings) -> None:
        self.db_path = Path(db_path)
        self.settings = settings

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(SCHEMA_SQL)

    # ---- Users ----

    def list_users(self) -> list[dict]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT u.*,
                       (SELECT COUNT(*) FROM sites s WHERE s.user_id = u.id) AS site_count,
                       (SELECT COUNT(*) FROM ssh_keys k WHERE k.user_id = u.id) AS key_count
                FROM users u
                ORDER BY u.id ASC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def count_admins(self) -> int:
        with self.connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS c FROM users WHERE role = 'admin'").fetchone()
            return int(row["c"]) if row else 0

    def get_user_by_id(self, user_id: int) -> dict | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return _row_to_dict(row)

    def get_user_by_username(self, username: str) -> dict | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            return _row_to_dict(row)

    def get_user_by_token(self, api_token: str) -> dict | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE api_token = ?", (api_token,)).fetchone()
            return _row_to_dict(row)

    def next_linux_uid(self) -> int:
        with self.connect() as conn:
            row = conn.execute("SELECT MAX(linux_uid) AS max_uid FROM users").fetchone()
            max_uid = row["max_uid"] if row and row["max_uid"] is not None else self.settings.uid_start - 1
            return max(self.settings.uid_start, int(max_uid) + 1)

    def create_user(
        self,
        username: str,
        role: str,
        password_hash: str,
        linux_password_hash: str,
        api_token: str,
        linux_uid: int | None = None,
    ) -> dict:
        if role not in {"admin", "user"}:
            raise ValidationError("Role must be 'admin' or 'user'.")
        uid = linux_uid if linux_uid is not None else self.next_linux_uid()
        now = utc_now_iso()
        with self.connect() as conn:
            try:
                cur = conn.execute(
                    """
                    INSERT INTO users (username, role, linux_uid, password_hash, linux_password_hash, api_token, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (username, role, uid, password_hash, linux_password_hash, api_token, now),
                )
            except sqlite3.IntegrityError as exc:
                raise ValidationError(f"User '{username}' already exists.") from exc
            user_id = cur.lastrowid
        user = self.get_user_by_id(int(user_id))
        assert user is not None
        return user

    def update_user_passwords(self, user_id: int, password_hash: str, linux_password_hash: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE users SET password_hash = ?, linux_password_hash = ? WHERE id = ?",
                (password_hash, linux_password_hash, user_id),
            )

    def update_user_token(self, user_id: int, api_token: str) -> None:
        with self.connect() as conn:
            conn.execute("UPDATE users SET api_token = ? WHERE id = ?", (api_token, user_id))

    def delete_user(self, user_id: int) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM users WHERE id = ?", (user_id,))

    # ---- SSH Keys ----

    def list_ssh_keys_for_user(self, user_id: int) -> list[dict]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM ssh_keys WHERE user_id = ? ORDER BY id ASC", (user_id,)
            ).fetchall()
            return [dict(r) for r in rows]

    def add_ssh_key(self, user_id: int, label: str, public_key: str) -> dict:
        clean_label = (label or "default").strip()[:64] or "default"
        now = utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                "INSERT INTO ssh_keys (user_id, label, public_key, created_at) VALUES (?, ?, ?, ?)",
                (user_id, clean_label, public_key, now),
            )
            row = conn.execute("SELECT * FROM ssh_keys WHERE id = ?", (cur.lastrowid,)).fetchone()
            assert row is not None
            return dict(row)

    def delete_ssh_key(self, key_id: int, user_id: int | None = None) -> bool:
        with self.connect() as conn:
            if user_id is None:
                cur = conn.execute("DELETE FROM ssh_keys WHERE id = ?", (key_id,))
            else:
                cur = conn.execute("DELETE FROM ssh_keys WHERE id = ? AND user_id = ?", (key_id, user_id))
            return cur.rowcount > 0

    # ---- Sites ----

    def list_sites(self, user_id: int | None = None) -> list[dict]:
        with self.connect() as conn:
            if user_id is None:
                rows = conn.execute(
                    """
                    SELECT s.*, u.username
                    FROM sites s
                    JOIN users u ON u.id = s.user_id
                    ORDER BY s.port ASC, s.id ASC
                    """
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT s.*, u.username
                    FROM sites s
                    JOIN users u ON u.id = s.user_id
                    WHERE s.user_id = ?
                    ORDER BY s.port ASC, s.id ASC
                    """,
                    (user_id,),
                ).fetchall()
            return [_row_to_dict(r) for r in rows if r is not None]

    def get_site_by_id(self, site_id: int) -> dict | None:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT s.*, u.username
                FROM sites s
                JOIN users u ON u.id = s.user_id
                WHERE s.id = ?
                """,
                (site_id,),
            ).fetchone()
            return _row_to_dict(row)

    def get_site_by_user_and_name(self, user_id: int, name: str) -> dict | None:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT s.*, u.username
                FROM sites s
                JOIN users u ON u.id = s.user_id
                WHERE s.user_id = ? AND s.name = ?
                """,
                (user_id, name),
            ).fetchone()
            return _row_to_dict(row)

    def available_ports(self) -> list[int]:
        with self.connect() as conn:
            rows = conn.execute("SELECT port FROM sites").fetchall()
            used = {int(r["port"]) for r in rows}
        return [
            port
            for port in range(self.settings.port_range_start, self.settings.port_range_end + 1)
            if port not in used
        ]

    def next_available_port(self) -> int:
        avail = self.available_ports()
        if avail:
            return avail[0]
        raise ValidationError(
            f"All ports in range {self.settings.port_range_start}-{self.settings.port_range_end} are assigned."
        )

    def create_site(
        self,
        user_id: int,
        name: str,
        port: int | None = None,
        mode: str = "static",
        start_command: str = "",
        static_dir: str = "public",
        work_dir: str = ".",
        spa_fallback: bool = False,
        auto_start: bool = True,
    ) -> dict:
        if mode not in {"static", "app"}:
            raise ValidationError("Mode must be 'static' or 'app'.")
        assigned_port = port if port is not None else self.next_available_port()
        now = utc_now_iso()
        with self.connect() as conn:
            try:
                cur = conn.execute(
                    """
                    INSERT INTO sites (
                        user_id, name, port, mode, start_command, static_dir, work_dir,
                        spa_fallback, auto_start, env_json, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', ?)
                    """,
                    (
                        user_id,
                        name,
                        assigned_port,
                        mode,
                        start_command,
                        static_dir,
                        work_dir,
                        1 if spa_fallback else 0,
                        1 if auto_start else 0,
                        now,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                msg = str(exc).lower()
                if "port" in msg:
                    raise ValidationError(f"Port {assigned_port} is already assigned to another site.") from exc
                raise ValidationError(f"Site '{name}' already exists for this user.") from exc
            site_id = cur.lastrowid
        site = self.get_site_by_id(int(site_id))
        assert site is not None
        return site

    def update_site_config(
        self,
        site_id: int,
        mode: str,
        start_command: str,
        static_dir: str,
        work_dir: str,
        spa_fallback: bool,
        auto_start: bool,
        port: int | None = None,
    ) -> dict:
        if mode not in {"static", "app"}:
            raise ValidationError("Mode must be 'static' or 'app'.")
        with self.connect() as conn:
            try:
                if port is not None:
                    conn.execute(
                        """
                        UPDATE sites
                        SET mode = ?, start_command = ?, static_dir = ?, work_dir = ?,
                            spa_fallback = ?, auto_start = ?, port = ?
                        WHERE id = ?
                        """,
                        (
                            mode,
                            start_command,
                            static_dir,
                            work_dir,
                            1 if spa_fallback else 0,
                            1 if auto_start else 0,
                            port,
                            site_id,
                        ),
                    )
                else:
                    conn.execute(
                        """
                        UPDATE sites
                        SET mode = ?, start_command = ?, static_dir = ?, work_dir = ?,
                            spa_fallback = ?, auto_start = ?
                        WHERE id = ?
                        """,
                        (
                            mode,
                            start_command,
                            static_dir,
                            work_dir,
                            1 if spa_fallback else 0,
                            1 if auto_start else 0,
                            site_id,
                        ),
                    )
            except sqlite3.IntegrityError as exc:
                raise ValidationError(f"Port {port} is already in use.") from exc
        site = self.get_site_by_id(site_id)
        assert site is not None
        return site

    def update_site_port(self, site_id: int, new_port: int) -> dict:
        with self.connect() as conn:
            try:
                conn.execute("UPDATE sites SET port = ? WHERE id = ?", (new_port, site_id))
            except sqlite3.IntegrityError as exc:
                raise ValidationError(f"Port {new_port} is already in use.") from exc
        site = self.get_site_by_id(site_id)
        assert site is not None
        return site

    def set_site_env(self, site_id: int, env_dict: dict[str, str]) -> dict:
        serialized = json.dumps(env_dict, sort_keys=True)
        with self.connect() as conn:
            conn.execute("UPDATE sites SET env_json = ? WHERE id = ?", (serialized, site_id))
        site = self.get_site_by_id(site_id)
        assert site is not None
        return site

    def delete_site(self, site_id: int) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM sites WHERE id = ?", (site_id,))

    # ---- App Settings (non-secret admin config) ----

    def get_app_settings(self) -> dict[str, str]:
        with self.connect() as conn:
            rows = conn.execute("SELECT key, value FROM app_settings").fetchall()
            return {str(r["key"]): str(r["value"]) for r in rows}

    def set_app_settings(self, updates: dict[str, str]) -> None:
        now = utc_now_iso()
        with self.connect() as conn:
            for key, value in updates.items():
                conn.execute(
                    """
                    INSERT INTO app_settings (key, value, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                    """,
                    (str(key), str(value), now),
                )

    # ---- Site Domains (OPNsense ACME + HAProxy) ----

    _DOMAIN_UPDATABLE_FIELDS = frozenset(
        {
            "status",
            "status_detail",
            "cert_mode",
            "acme_cert_uuid",
            "cert_ref_id",
            "haproxy_server_uuid",
            "haproxy_backend_uuid",
            "haproxy_acl_uuid",
            "haproxy_action_uuid",
            "last_verified_at",
            "last_http_status",
            "cert_not_after",
        }
    )

    def list_domains_for_site(self, site_id: int) -> list[dict]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM site_domains WHERE site_id = ? ORDER BY domain ASC",
                (site_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def list_all_domains(self) -> list[dict]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT d.*, s.name AS site_name, s.port AS site_port, s.user_id, u.username
                FROM site_domains d
                JOIN sites s ON s.id = d.site_id
                JOIN users u ON u.id = s.user_id
                ORDER BY d.domain ASC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def get_domain_by_id(self, domain_id: int) -> dict | None:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT d.*, s.name AS site_name, s.port AS site_port, s.user_id, u.username
                FROM site_domains d
                JOIN sites s ON s.id = d.site_id
                JOIN users u ON u.id = s.user_id
                WHERE d.id = ?
                """,
                (domain_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def get_domain_by_name(self, domain: str) -> dict | None:
        cleaned = (domain or "").strip().lower().rstrip(".")
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT d.*, s.name AS site_name, s.port AS site_port, s.user_id, u.username
                FROM site_domains d
                JOIN sites s ON s.id = d.site_id
                JOIN users u ON u.id = s.user_id
                WHERE d.domain = ?
                """,
                (cleaned,),
            ).fetchone()
            return dict(row) if row is not None else None

    def create_site_domain(self, site_id: int, domain: str) -> dict:
        now = utc_now_iso()
        with self.connect() as conn:
            try:
                cur = conn.execute(
                    """
                    INSERT INTO site_domains (site_id, domain, status, created_at, updated_at)
                    VALUES (?, ?, 'pending', ?, ?)
                    """,
                    (site_id, domain, now, now),
                )
            except sqlite3.IntegrityError as exc:
                raise ValidationError(f"Domain '{domain}' is already assigned to a site.") from exc
            domain_id = int(cur.lastrowid)
        rec = self.get_domain_by_id(domain_id)
        assert rec is not None
        return rec

    def update_site_domain(self, domain_id: int, **fields) -> dict:
        invalid = set(fields.keys()) - self._DOMAIN_UPDATABLE_FIELDS
        if invalid:
            raise ValueError(f"Invalid site_domains field(s): {', '.join(sorted(invalid))}")
        if not fields:
            rec = self.get_domain_by_id(domain_id)
            assert rec is not None
            return rec
        fields["updated_at"] = utc_now_iso()
        cols = list(fields.keys())
        set_clause = ", ".join(f"{c} = ?" for c in cols)
        values = [fields[c] for c in cols] + [domain_id]
        with self.connect() as conn:
            conn.execute(f"UPDATE site_domains SET {set_clause} WHERE id = ?", values)
        rec = self.get_domain_by_id(domain_id)
        assert rec is not None
        return rec

    def delete_site_domain(self, domain_id: int) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM site_domains WHERE id = ?", (domain_id,))

    def count_domains_using_cert_ref(self, cert_ref_id: str, exclude_domain_id: int | None = None) -> int:
        if not cert_ref_id:
            return 0
        with self.connect() as conn:
            if exclude_domain_id is None:
                row = conn.execute(
                    "SELECT COUNT(*) AS c FROM site_domains WHERE cert_ref_id = ?",
                    (cert_ref_id,),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT COUNT(*) AS c FROM site_domains WHERE cert_ref_id = ? AND id != ?",
                    (cert_ref_id, exclude_domain_id),
                ).fetchone()
            return int(row["c"]) if row else 0
