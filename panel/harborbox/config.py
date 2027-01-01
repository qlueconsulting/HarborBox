"""Configuration management for HarborBox."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import secrets


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class Settings:
    """Runtime settings loaded from environment variables or explicit overrides."""

    data_dir: Path = Path("/data")
    home_dir: Path = Path("/home")
    port_range_start: int = 8100
    port_range_end: int = 8150
    ssh_port: int = 2222
    public_host: str = ""
    admin_user: str = "admin"
    admin_password: str = ""
    cookie_secure: bool = False
    dry_run: bool = False
    session_secret: str = ""
    caddy_admin_url: str = "http://127.0.0.1:2019"
    supervisor_conf: str = "/etc/supervisor/supervisord.conf"
    uid_start: int = 2000
    opnsense_url: str = ""
    opnsense_api_key: str = ""
    opnsense_api_secret: str = ""
    opnsense_verify_ssl: bool = False
    opnsense_ca_bundle: str = ""
    opnsense_backend_host: str = ""
    opnsense_haproxy_frontend_uuid: str = ""
    opnsense_acme_account_uuid: str = ""
    opnsense_acme_validation_uuid: str = ""
    opnsense_acme_automation_uuid: str = ""
    opnsense_blocked_domains: str = ""
    opnsense_verify_timeout: int = 10
    opnsense_acme_poll_timeout: int = 90

    def __post_init__(self) -> None:
        self.data_dir = Path(self.data_dir)
        self.home_dir = Path(self.home_dir)
        if self.port_range_start < 1024 or self.port_range_end > 65535 or self.port_range_start > self.port_range_end:
            raise ValueError("Invalid PORT_RANGE_START / PORT_RANGE_END")

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            data_dir=Path(os.environ.get("HARBORBOX_DATA_DIR", "/data")),
            home_dir=Path(os.environ.get("HARBORBOX_HOME_DIR", "/home")),
            port_range_start=int(os.environ.get("PORT_RANGE_START", "8100")),
            port_range_end=int(os.environ.get("PORT_RANGE_END", "8150")),
            ssh_port=int(os.environ.get("SSH_PORT", "2222")),
            public_host=os.environ.get("PUBLIC_HOST", "").strip(),
            admin_user=os.environ.get("ADMIN_USER", "admin").strip() or "admin",
            admin_password=os.environ.get("ADMIN_PASSWORD", ""),
            cookie_secure=_parse_bool(os.environ.get("COOKIE_SECURE"), False),
            dry_run=_parse_bool(os.environ.get("HARBORBOX_DRY_RUN"), False),
            session_secret=os.environ.get("SESSION_SECRET", "").strip(),
            caddy_admin_url=os.environ.get("CADDY_ADMIN_URL", "http://127.0.0.1:2019").strip(),
            supervisor_conf=os.environ.get("SUPERVISOR_CONF", "/etc/supervisor/supervisord.conf").strip(),
            opnsense_url=os.environ.get("OPNSENSE_URL", "").strip().rstrip("/"),
            opnsense_api_key=os.environ.get("OPNSENSE_API_KEY", "").strip(),
            opnsense_api_secret=os.environ.get("OPNSENSE_API_SECRET", "").strip(),
            opnsense_verify_ssl=_parse_bool(os.environ.get("OPNSENSE_VERIFY_SSL"), False),
            opnsense_ca_bundle=os.environ.get("OPNSENSE_CA_BUNDLE", "").strip(),
            opnsense_backend_host=os.environ.get("OPNSENSE_BACKEND_HOST", "").strip(),
            opnsense_haproxy_frontend_uuid=os.environ.get("OPNSENSE_HAPROXY_FRONTEND_UUID", "").strip(),
            opnsense_acme_account_uuid=os.environ.get("OPNSENSE_ACME_ACCOUNT_UUID", "").strip(),
            opnsense_acme_validation_uuid=os.environ.get("OPNSENSE_ACME_VALIDATION_UUID", "").strip(),
            opnsense_acme_automation_uuid=os.environ.get("OPNSENSE_ACME_AUTOMATION_UUID", "").strip(),
            opnsense_blocked_domains=os.environ.get("OPNSENSE_BLOCKED_DOMAINS", "").strip(),
            opnsense_verify_timeout=int(os.environ.get("OPNSENSE_VERIFY_TIMEOUT", "10")),
            opnsense_acme_poll_timeout=int(os.environ.get("OPNSENSE_ACME_POLL_TIMEOUT", "90")),
        )

    @property
    def db_path(self) -> Path:
        return self.data_dir / "harborbox.db"

    @property
    def generated_dir(self) -> Path:
        return self.data_dir / "generated"

    @property
    def supervisor_dir(self) -> Path:
        return self.generated_dir / "supervisor"

    @property
    def caddy_file(self) -> Path:
        return self.generated_dir / "Caddyfile"

    @property
    def env_dir(self) -> Path:
        return self.generated_dir / "env"

    @property
    def logs_dir(self) -> Path:
        return self.data_dir / "logs"

    @property
    def ssh_host_keys_dir(self) -> Path:
        return self.data_dir / "ssh_host_keys"

    @property
    def secret_key_path(self) -> Path:
        return self.data_dir / ".session_secret"

    def resolve_session_secret(self) -> str:
        """Return configured session secret or persist a generated one in data_dir."""
        if self.session_secret:
            return self.session_secret
        self.data_dir.mkdir(parents=True, exist_ok=True)
        if self.secret_key_path.exists():
            existing = self.secret_key_path.read_text(encoding="utf-8").strip()
            if existing:
                self.session_secret = existing
                return existing
        generated = secrets.token_urlsafe(48)
        self.secret_key_path.write_text(generated + "\n", encoding="utf-8")
        try:
            os.chmod(self.secret_key_path, 0o600)
        except OSError:
            pass
        self.session_secret = generated
        return generated
