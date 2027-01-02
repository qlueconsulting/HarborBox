# HarborBox — Operational Knowledge Files (OKF)

Master index for HarborBox's architecture, invariants, security boundaries, OPNsense integration, and testing/release process.

## Domain Docs

| Doc | Scope |
| --- | --- |
| [architecture-and-runtime.md](architecture-and-runtime.md) | Single-container stack, SQLite schema, port pool, Caddy v2, Supervisord, `harborbox-launch`, `site` CLI |
| [security-and-rbac.md](security-and-rbac.md) | Authentication, CSRF, RBAC, ownership boundaries, input validators, SSH keys, secret hygiene |
| [opnsense-integration.md](opnsense-integration.md) | Least-privilege `harborbox-bot` permissions, OPNsense ACME Client & HAProxy APIs, cert safety, live HTTPS verification |
| [testing-and-release.md](testing-and-release.md) | `pytest` CI parity, local dry-run server, GitHub Actions GHCR build, acceptance test matrix |

## Key File Map

| Path | Responsibility |
| --- | --- |
| `panel/harborbox/app.py` | FastAPI Web UI, CSRF/session auth, RBAC, and `/api/v1/*` Bearer REST API |
| `panel/harborbox/config.py` | `Settings` dataclass loaded from environment variables (including `OPNSENSE_*`) |
| `panel/harborbox/db.py` | SQLite WAL wrapper, schema init, users/SSH keys/sites/`app_settings`/`site_domains` CRUD |
| `panel/harborbox/security.py` | bcrypt/shadow password hashing, validators, SSH keypair generation, session & CSRF signing |
| `panel/harborbox/system.py` | Linux users, `authorized_keys`, Caddyfile rendering/reload, Supervisor configs, logs |
| `panel/harborbox/opnsense.py` | `OpnsenseClient`, `OpnsenseManager`, wildcard reuse, HTTP-01 issuance, HAProxy sync, TLS/HTTP verifier |
| `panel/harborbox/bootstrap.py` | Startup reconciliation: DB schema, initial admin seed, OS users, SSH keys, configs |
| `panel/harborbox/templates/` | Jinja2 templates (`dashboard.html`, `site_detail.html`, `admin_users.html`, `admin_sites.html`, `admin_proxy_guide.html`, `account.html`, `login.html`, `base.html`) |
| `scripts/harborbox-launch.py` | Process wrapper for app-mode sites (`.env` merge, protected `PORT`/`HOST`/`SITE_NAME`, local venv/bin `PATH`) |
| `scripts/site-cli.py` | Per-user SSH CLI (`site`) calling `/api/v1/*` with `~/.harborbox-token` |
| `config/supervisord.conf` | Launches `sshd`, `caddy`, `panel`, and includes `/data/generated/supervisor/*.conf` |
| `.github/workflows/docker-publish.yml` | Runs `pytest -v` then builds and pushes `ghcr.io/qlueconsulting/harborbox:latest` |

## Decision Log

1. **Single-container plain-HTTP architecture:** All sites run on plain HTTP inside dedicated ports (`PORT_RANGE_START`–`PORT_RANGE_END`, default `8100–8150`); TLS is terminated upstream by OPNsense HAProxy.
2. **Self-service multi-site & port management:** After an admin creates a user (with password and optional initial SSH key), users can create multiple sites, pick or reassign free ports, switch static/app mode, manage env vars, and delete site bindings via Web UI, REST API v1, or `site` CLI.
3. **Preserve site files on port change and deletion:** Port reassignments rebind Caddy/Supervisor and HAProxy automatically; deleting a site unregisters bindings and releases the port while keeping `~/sites/<name>/` intact on disk.
4. **Fail-loud Caddy reloads:** Use explicit `admin 127.0.0.1:2019` (avoiding `localhost` IPv4/IPv6 ambiguity), pass `--address` and `--force`, fall back to `supervisorctl restart caddy`, and surface errors as flash/HTTP errors instead of swallowing them.
5. **In-memory SSH keypair generation:** Admin-generated OpenSSH keypairs (Ed25519 / RSA-4096) are never persisted as private keys on disk; only the public key is saved to SQLite and synced to `~/.ssh/authorized_keys`.
6. **Least-privilege OPNsense automation:** OPNsense integration uses a scoped API-only user (`harborbox-bot` in `harborbox-api` group with only `Services: ACME Client` and `Services: HAProxy`). Credentials live exclusively in `.env`; non-secret UUID selections live in SQLite `app_settings`.
7. **Wildcard reuse + HTTP-01 fallback:** Check existing HAProxy frontend certs and issued ACME certs for exact/single-level wildcard matches first; otherwise issue a per-domain EC-256 cert via HTTP-01. Never delete pre-existing certs HarborBox did not create.
8. **Any valid FQDN with blocklist guardrails:** Users may attach any valid bare FQDN except reserved hosts (`localhost`, etc.), IPs/wildcards, OPNsense's hostname, `PUBLIC_HOST`, and admin-configured blocked domains/suffixes.
