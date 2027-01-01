"""Security helpers, password hashing, input validators, sessions, and CSRF tokens."""

from __future__ import annotations

import base64
import hmac
import hashlib
import ipaddress
from pathlib import Path, PurePosixPath
import re
import secrets
import subprocess
from typing import TYPE_CHECKING

import bcrypt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

if TYPE_CHECKING:
    from .config import Settings

USERNAME_RE = re.compile(r"^[a-z][a-z0-9_-]{1,30}$")
SITE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
RESERVED_DOMAINS = {"localhost", "localdomain"}
RESERVED_DOMAIN_SUFFIXES = (".localhost", ".localdomain", ".invalid")
SSH_KEY_TYPES = {
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
}
SSH_B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")

RESERVED_USERNAMES = {
    "root",
    "daemon",
    "bin",
    "sys",
    "sync",
    "games",
    "man",
    "lp",
    "mail",
    "news",
    "uucp",
    "proxy",
    "www-data",
    "backup",
    "list",
    "irc",
    "gnats",
    "nobody",
    "systemd-network",
    "systemd-resolve",
    "messagebus",
    "sshd",
    "ubuntu",
    "harborbox",
    "caddy",
}


class ValidationError(ValueError):
    """Raised when user-supplied input fails validation."""


def hash_panel_password(password: str) -> str:
    """Hash a Web UI password using bcrypt."""
    if not password or len(password) < 8:
        raise ValidationError("Password must be at least 8 characters long.")
    if len(password.encode("utf-8")) > 72:
        raise ValidationError("Password must be at most 72 bytes.")
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12))
    return hashed.decode("utf-8")


def verify_panel_password(password: str, hashed: str) -> bool:
    """Verify a Web UI password against its stored bcrypt hash."""
    if not password or not hashed:
        return False
    try:
        return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))
    except ValueError:
        return False


def hash_linux_password(password: str, dry_run: bool = False) -> str:
    """Generate a SHA-512 crypt hash compatible with /etc/shadow via openssl."""
    if not password or len(password) < 8:
        raise ValidationError("Password must be at least 8 characters long.")
    if "\n" in password or "\r" in password or "\x00" in password:
        raise ValidationError("Password cannot contain newline or NUL characters.")

    try:
        proc = subprocess.run(
            ["openssl", "passwd", "-6", "-stdin"],
            input=password + "\n",
            text=True,
            capture_output=True,
            check=False,
            timeout=10,
        )
        if proc.returncode == 0 and proc.stdout.strip().startswith("$6$"):
            return proc.stdout.strip()
    except (FileNotFoundError, OSError, subprocess.SubprocessError):
        pass

    if dry_run:
        salt = secrets.token_hex(8)
        digest = hashlib.sha256((salt + password).encode("utf-8")).hexdigest()[:43]
        return f"$6${salt}${digest}"

    raise RuntimeError("openssl passwd -6 failed; cannot generate Linux shadow hash.")


def validate_username(username: str) -> str:
    cleaned = (username or "").strip().lower()
    if not USERNAME_RE.match(cleaned):
        raise ValidationError(
            "Username must be 2-31 chars, start with a-z, and contain only lowercase letters, digits, '-' or '_'."
        )
    if cleaned in RESERVED_USERNAMES:
        raise ValidationError(f"Username '{cleaned}' is reserved.")
    return cleaned


def validate_site_name(name: str) -> str:
    cleaned = (name or "").strip().lower()
    if not SITE_NAME_RE.match(cleaned):
        raise ValidationError(
            "Site name must be 1-48 chars, start with a-z or 0-9, and contain only lowercase letters, digits, '-' or '_'."
        )
    return cleaned


def validate_domain(raw_domain: str, blocked_domains: set[str] | None = None) -> str:
    cleaned = (raw_domain or "").strip().lower()
    if not cleaned:
        raise ValidationError("Domain name is required.")
    if any(ch in cleaned for ch in (" ", "\t", "\n", "\r", "\x00")):
        raise ValidationError("Domain cannot contain whitespace or control characters.")
    if "://" in cleaned or "/" in cleaned or ":" in cleaned or "*" in cleaned:
        raise ValidationError("Enter a bare hostname or subdomain (no http://, path, port, or wildcard).")
    if cleaned.endswith("."):
        cleaned = cleaned[:-1]
    if not cleaned or len(cleaned) > 253:
        raise ValidationError("Domain must be between 1 and 253 characters.")

    try:
        ipaddress.ip_address(cleaned)
        raise ValidationError("IP addresses cannot be used as custom domains.")
    except ValueError:
        pass

    labels = cleaned.split(".")
    if len(labels) < 2:
        raise ValidationError("Domain must be a fully qualified hostname (e.g. app.example.com).")
    for label in labels:
        if not DOMAIN_LABEL_RE.match(label):
            raise ValidationError(
                f"Invalid domain label '{label}'. Use only letters, digits, and internal hyphens."
            )
    if labels[-1].isdigit():
        raise ValidationError("Top-level domain cannot be all numeric.")

    if cleaned in RESERVED_DOMAINS or cleaned.endswith(RESERVED_DOMAIN_SUFFIXES):
        raise ValidationError(f"Domain '{cleaned}' is reserved.")

    if blocked_domains:
        for rule in blocked_domains:
            norm = (rule or "").strip().lower().rstrip(".")
            if not norm:
                continue
            if norm.startswith("*."):
                suffix = norm[1:]  # e.g. ".admin.example.com"
                if cleaned.endswith(suffix):
                    raise ValidationError(f"Domain '{cleaned}' is blocked by administrator policy.")
            elif cleaned == norm:
                raise ValidationError(f"Domain '{cleaned}' is reserved or blocked by administrator policy.")

    return cleaned


def validate_ssh_public_key(raw_key: str) -> str:
    cleaned = (raw_key or "").strip()
    if not cleaned or "\n" in cleaned or "\r" in cleaned or "\x00" in cleaned:
        raise ValidationError("SSH public key must be a single line without control characters.")
    parts = cleaned.split(None, 2)
    if len(parts) < 2:
        raise ValidationError("Invalid SSH public key format (expected '<type> <base64> [comment]').")
    key_type, key_blob = parts[0], parts[1]
    if key_type not in SSH_KEY_TYPES:
        raise ValidationError(f"Unsupported SSH key type '{key_type}'.")
    if len(key_blob) < 32 or not SSH_B64_RE.match(key_blob):
        raise ValidationError("Invalid SSH public key base64 payload.")
    return cleaned


def validate_rel_subpath(raw_path: str, field_name: str = "path", default: str = ".") -> str:
    cleaned = (raw_path or "").strip()
    if not cleaned:
        cleaned = default
    if "\x00" in cleaned or "\n" in cleaned or "\r" in cleaned:
        raise ValidationError(f"{field_name} contains invalid characters.")
    if "\\" in cleaned:
        raise ValidationError(f"{field_name} must use forward slashes ('/').")
    if cleaned.startswith("/") or (len(cleaned) >= 2 and cleaned[1] == ":"):
        raise ValidationError(f"{field_name} must be a relative path inside the site directory.")
    posix = PurePosixPath(cleaned)
    if any(part == ".." for part in posix.parts):
        raise ValidationError(f"{field_name} cannot contain '..' traversal segments.")
    normalized = posix.as_posix()
    return "." if normalized == "" else normalized


def safe_resolve_under(base_dir: Path, rel_subpath: str) -> Path:
    """Resolve a validated relative subpath and confirm it stays under base_dir."""
    rel = validate_rel_subpath(rel_subpath)
    base_resolved = base_dir.resolve()
    target = (base_resolved / rel).resolve()
    if target != base_resolved and base_resolved not in target.parents:
        raise ValidationError("Resolved path escapes the allowed site directory.")
    return target


def validate_port(port: int, settings: "Settings") -> int:
    try:
        port_int = int(port)
    except (TypeError, ValueError) as exc:
        raise ValidationError("Port must be an integer.") from exc
    if port_int < settings.port_range_start or port_int > settings.port_range_end:
        raise ValidationError(
            f"Port {port_int} is outside the configured range {settings.port_range_start}-{settings.port_range_end}."
        )
    return port_int


def validate_env_key(key: str) -> str:
    cleaned = (key or "").strip()
    if not ENV_KEY_RE.match(cleaned):
        raise ValidationError("Environment variable key must match [A-Za-z_][A-Za-z0-9_]*.")
    if cleaned == "PORT":
        raise ValidationError("PORT is managed automatically from the assigned site port.")
    return cleaned


def validate_env_value(value: str) -> str:
    if "\x00" in value or "\n" in value or "\r" in value:
        raise ValidationError("Environment variable value cannot contain newlines or NUL characters.")
    if len(value) > 4096:
        raise ValidationError("Environment variable value exceeds 4096 characters.")
    return value


def validate_start_command(command: str, mode: str) -> str:
    cleaned = (command or "").strip()
    if "\x00" in cleaned or "\n" in cleaned or "\r" in cleaned:
        raise ValidationError("Start command must be a single line without control characters.")
    if mode == "app" and not cleaned:
        raise ValidationError("Start command is required when mode is 'app'.")
    if len(cleaned) > 1024:
        raise ValidationError("Start command cannot exceed 1024 characters.")
    return cleaned


def generate_api_token() -> str:
    return f"hb_{secrets.token_urlsafe(32)}"


def generate_ssh_keypair(
    key_type: str = "ed25519",
    comment: str = "",
    passphrase: str = "",
) -> dict[str, str]:
    """Generate an OpenSSH keypair in memory without persisting the private key."""
    clean_type = (key_type or "ed25519").strip().lower()
    if clean_type not in {"ed25519", "rsa"}:
        raise ValidationError("Unsupported key type. Choose 'ed25519' or 'rsa'.")

    if "\x00" in passphrase:
        raise ValidationError("Passphrase cannot contain NUL characters.")
    if len(passphrase) > 256:
        raise ValidationError("Passphrase cannot exceed 256 characters.")

    raw_comment = comment or ""
    if "\x00" in raw_comment or "\n" in raw_comment or "\r" in raw_comment:
        raise ValidationError("Key comment cannot contain control characters.")
    clean_comment = re.sub(r"\s+", "-", raw_comment.strip())[:128]

    encryption: serialization.KeySerializationEncryption
    if passphrase:
        encryption = serialization.BestAvailableEncryption(passphrase.encode("utf-8"))
    else:
        encryption = serialization.NoEncryption()

    if clean_type == "ed25519":
        priv_obj = ed25519.Ed25519PrivateKey.generate()
    else:
        priv_obj = rsa.generate_private_key(public_exponent=65537, key_size=4096)

    private_key = priv_obj.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.OpenSSH,
        encryption_algorithm=encryption,
    ).decode("utf-8")

    public_base = priv_obj.public_key().public_bytes(
        encoding=serialization.Encoding.OpenSSH,
        format=serialization.PublicFormat.OpenSSH,
    ).decode("utf-8")
    public_key = f"{public_base} {clean_comment}" if clean_comment else public_base
    public_key = validate_ssh_public_key(public_key)

    blob_b64 = public_key.split(None, 2)[1]
    digest = hashlib.sha256(base64.b64decode(blob_b64)).digest()
    fingerprint = "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")

    return {
        "key_type": clean_type,
        "public_key": public_key,
        "private_key": private_key,
        "fingerprint": fingerprint,
    }


class SessionManager:
    """Signs and verifies browser session cookies and per-session CSRF tokens."""

    def __init__(self, secret_key: str, max_age_seconds: int = 60 * 60 * 24 * 7) -> None:
        self.serializer = URLSafeTimedSerializer(secret_key, salt="harborbox-session-v1")
        self.csrf_secret = hashlib.sha256((secret_key + ":csrf").encode("utf-8")).digest()
        self.max_age_seconds = max_age_seconds

    def create_session_token(self, user_id: int) -> str:
        nonce = secrets.token_hex(16)
        return self.serializer.dumps({"uid": user_id, "nonce": nonce})

    def parse_session_token(self, token: str | None) -> dict | None:
        if not token:
            return None
        try:
            data = self.serializer.loads(token, max_age=self.max_age_seconds)
            if isinstance(data, dict) and isinstance(data.get("uid"), int) and isinstance(data.get("nonce"), str):
                return data
        except (BadSignature, SignatureExpired):
            return None
        return None

    def csrf_token_for(self, session_nonce: str) -> str:
        return hmac.new(self.csrf_secret, session_nonce.encode("utf-8"), hashlib.sha256).hexdigest()

    def verify_csrf(self, session_nonce: str, submitted_token: str | None) -> bool:
        if not session_nonce or not submitted_token:
            return False
        expected = self.csrf_token_for(session_nonce)
        return hmac.compare_digest(expected, submitted_token)
