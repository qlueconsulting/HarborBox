# Security, RBAC & Validation Invariants

## Authentication & Authorization

- **Web UI sessions**: Signed cookie (`harborbox_session`) via `itsdangerous.URLSafeTimedSerializer`, `HttpOnly`, `SameSite=Lax`, `Secure` controlled by `COOKIE_SECURE`.
- **CSRF protection**: Per-session HMAC token (`SessionManager.csrf_token_for`). Every state-changing cookie-authenticated `POST` route calls `_verify_csrf(nonce, csrf_token)` and returns `403` on mismatch/missing token.
- **RBAC**:
  - Admin routes (`/admin/users*`, `/admin/sites*`, `/admin/ssh-keys/generate`, `/admin/proxy-guide`, `/admin/opnsense/*`) require `_require_admin_user()` (`403` for non-admin users).
  - Site and domain routes (`/sites/{site_id}*`) require `_require_web_user()` and `_can_access_site(user, site)` (`admin` or matching `user_id`; otherwise `403`).
  - `POST /sites/create` always binds ownership to `int(user["id"])`.
  - Admins cannot delete themselves or the last remaining admin account.
- **Bearer API v1 (`/api/v1/*`)**:
  - Authenticated via `Authorization: Bearer <api_token>` (`~/.harborbox-token`, mode `0600`). Missing/invalid tokens return `401`.
  - All `/api/v1/sites/{name}*` lookups are scoped strictly to `user["id"]` (`get_site_by_user_and_name`), returning `404` for unknown or other users' sites.
  - `GET /api/v1/ports` returns only the configured range and list of unassigned ports—never other users' site names or usernames.

## Input Validation (`panel/harborbox/security.py`)

- `validate_username`: `^[a-z][a-z0-9_-]{1,30}$`, rejects Linux/system reserved names.
- `validate_site_name`: `^[a-z0-9][a-z0-9_-]{0,47}$`.
- `validate_domain`: bare lowercase FQDN (1–253 chars, ≥2 labels, non-numeric TLD), rejects schemes, paths, ports, wildcards, whitespace/control chars, IPv4/IPv6 literals, reserved hosts/suffixes (`localhost`, `localdomain`, `.invalid`), OPNsense hostname, `PUBLIC_HOST`, and admin-blocked exact or `*.suffix` entries.
- `validate_port`: integer strictly inside `[port_range_start, port_range_end]`.
- `validate_rel_subpath` + `safe_resolve_under`: forward-slash relative path inside the site root; rejects absolute paths, drive letters, backslashes, control chars, and `..` traversal.
- `validate_ssh_public_key`: single-line OpenSSH key matching an allowed key type and valid base64 payload.
- `validate_env_key` / `validate_env_value`: `[A-Za-z_][A-Za-z0-9_]*`, rejects `PORT` (managed automatically), single-line ≤4096 chars.
- `validate_start_command`: single-line ≤1024 chars, required when `mode == "app"`.

## Secret Hygiene

- `.env`, `*.db*`, `data/`, `home/`, and `*_apikey.txt` are gitignored in `.gitignore`.
- `OPNSENSE_URL`, `OPNSENSE_API_KEY`, `OPNSENSE_API_SECRET`, `OPNSENSE_VERIFY_SSL`, and `OPNSENSE_CA_BUNDLE` are read strictly from environment variables and never persisted to SQLite.
- `generate_ssh_keypair()` generates Ed25519 or RSA-4096 keys in memory only; the private key is rendered once with `Cache-Control: no-store` / `Pragma: no-cache` and never written to disk or DB.
- API tokens can be rotated per user via `/account/token/rotate`, updating both SQLite and `~/.harborbox-token`.
