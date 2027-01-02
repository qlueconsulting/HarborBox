# HarborBox — Agent Instructions (`AGENTS.md`)

HarborBox is a single-container, multi-user web hosting platform (FastAPI + SQLite + OpenSSH/SFTP + Caddy v2 + Supervisord) with optional automated OPNsense ACME Client (HTTP-01 / wildcard reuse) and HAProxy reverse-proxy provisioning.

Read [okf/index.md](okf/index.md) before making architectural, security, database, Caddy/Supervisor, or OPNsense changes.

## Quick Commands

```powershell
# CI-equivalent test suite (Windows PowerShell)
.\.venv\Scripts\pytest -v --ignore=tests/test_mcp_server.py

# Full local test suite (includes untracked local MCP tests if present)
.\.venv\Scripts\pytest -v
```

```bash
# Container deployment on Linux Docker host
docker compose pull && docker compose up -d
```

## Non-Negotiable Invariants

1. **Server-Side RBAC, Ownership & CSRF:** Enforce `admin` vs `user` roles and `_can_access_site()` on every Web UI route, `/api/v1/*` Bearer route, and domain route. Verify CSRF tokens on every cookie-authenticated `POST`. Never leak other users' site names or usernames in `/api/v1/ports` or non-admin views.
2. **Self-Service Ownership Binding:** `POST /sites/create` and `POST /api/v1/sites` must always bind ownership to the authenticated user—never accept an arbitrary `user_id`.
3. **Preserve User Files on Disk:** Changing a site's port, switching modes, or removing a site binding must never delete files under `~/sites/<name>/`.
4. **Caddy Reload Reliability & Truthful Status:** Keep `admin 127.0.0.1:2019` (from `settings.caddy_admin_url`) in the generated Caddyfile, reload with `--address` and `--force`, fall back to `supervisorctl restart caddy` if `caddy reload` fails, and surface `RuntimeError` failures explicitly in the UI/API. `site_status()` must reflect Caddy's Supervisor state when not in `dry_run`.
5. **FastAPI Route Ordering:** Register specific routes such as `/api/v1/sites/{name}/domains*` **before** wildcard routes like `/api/v1/sites/{name}/{action}`.
6. **Zero Secrets in SQLite or Git:** Keep `OPNSENSE_API_KEY`, `OPNSENSE_API_SECRET`, and `ADMIN_PASSWORD` strictly in environment variables (`.env`), never in `app_settings` or committed files. Never commit `*_apikey.txt` or `.env`. Generated SSH private keys are returned in memory once with `Cache-Control: no-store`.
7. **OPNsense Pre-Existing Certificate Safety:** Never set `acme_cert_uuid` for pre-existing OPNsense certificates found during discovery, and never detach/delete any certificate that HarborBox did not create or that is still referenced by another domain. Always run HAProxy `configtest` and roll back frontend linkage on failure before `reconfigure`.
8. **Backwards-Compatible Schema & API:** Keep `SCHEMA_SQL` additive (`CREATE TABLE IF NOT EXISTS`). Keep `port` optional on `POST /sites/{site_id}/config` and `PATCH /api/v1/sites/{name}/config`.
9. **CI Test Independence:** Do not import untracked local files or rely on `from tests.<module>`—keep `TESTS_DIR` on `sys.path` in `tests/conftest.py` and verify with `--ignore=tests/test_mcp_server.py`.

## OKF Index

- [okf/index.md](okf/index.md) — Architecture summary, file map, and Decision Log
- [okf/architecture-and-runtime.md](okf/architecture-and-runtime.md) — Container services, SQLite schema, Caddy/Supervisor lifecycle
- [okf/security-and-rbac.md](okf/security-and-rbac.md) — Auth, CSRF, RBAC, validators, and secret hygiene
- [okf/opnsense-integration.md](okf/opnsense-integration.md) — Least-privilege OPNsense setup, API contracts, cert safety, verification
- [okf/testing-and-release.md](okf/testing-and-release.md) — Local dry-run workflow, CI/GHCR pipeline, acceptance test matrix
