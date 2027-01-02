# Testing, Local Development & Release

## Running Tests

```powershell
# Exact CI-equivalent suite (excludes untracked local MCP tests)
.\.venv\Scripts\pytest -v --ignore=tests/test_mcp_server.py

# Full local suite
.\.venv\Scripts\pytest -v
```

Test invariants:
- `tests/conftest.py` puts both `PANEL_DIR` (`panel/`) and `TESTS_DIR` (`tests/`) onto `sys.path`.
- Import sibling test helpers directly (`from test_opnsense import FakeOpnsense`), never via `from tests.test_opnsense import ...`, so CI passes without any untracked files.
- `FakeOpnsense.set_frontend` preserves existing option display labels (`value`) on `ssl_certificates` and `linkedActions` to match live OPNsense behavior.

## Local Dry-Run Server (Windows / Without Docker)

Use isolated scratch state outside the repo with `HARBORBOX_DRY_RUN=true`:

```powershell
$env:PYTHONPATH = "c:\AGY\harborbox\panel"
$env:HARBORBOX_DRY_RUN = "true"
$env:HARBORBOX_DATA_DIR = "<scratch>\data"
$env:HARBORBOX_HOME_DIR = "<scratch>\home"
$env:ADMIN_USER = "admin"
$env:ADMIN_PASSWORD = "<dev-password>"
$env:PUBLIC_HOST = "localhost"

.\.venv\Scripts\python.exe -m harborbox.bootstrap
.\.venv\Scripts\uvicorn.exe harborbox.app:create_app --factory --host 127.0.0.1 --port 8000
```

## CI/CD & Deployment (`.github/workflows/docker-publish.yml`)

- Pushes and PRs to `main` run the `test` job (`python-version: "3.12"`, `pip install -r panel/requirements.txt`, `pytest -v`).
- On push to `main` or `v*.*.*` tags, `build-and-push` builds `linux/amd64` and pushes to `ghcr.io/qlueconsulting/harborbox:latest`.
- Deploy updates on the Linux Docker host:

```bash
docker compose pull && docker compose up -d
```

## Acceptance Test Matrix

| Area | Scenario | Expected Result |
| --- | --- | --- |
| Auth & RBAC | Non-admin hits `/admin/*` or another user's `/sites/{id}*` | HTTP `403` |
| CSRF | Cookie POST with missing/tampered `csrf_token` | HTTP `403` |
| Bearer API | Missing/invalid token on `/api/v1/*` | HTTP `401` |
| Route Order | `POST /api/v1/sites/{name}/domains` | Hits domain handler (HTTP `201`), not `/{action}` (`400`) |
| Ports | User creates sites, moves port, deletes site | Free ports update; Caddyfile updates; uploaded files remain intact |
| Port Exhaustion | All ports in range assigned | UI disables submit; DB/API return clear `ValidationError` / `400` |
| Caddy Reload | `caddy reload` fails in live mode | Falls back to `supervisorctl restart caddy`; raises `RuntimeError` if both fail; surfaced in UI `flash-err` |
| Domain Validation | IP, wildcard, scheme, port, reserved, or blocked domain | Rejected cleanly with `ValidationError` / `400` |
| OPNsense Auth | Bad key/secret (`401`) or missing privilege (`403`) | Explicit error message naming key/secret or `Services: HAProxy`/`Services: ACME Client` |
| OPNsense Certs | Wildcard match vs. new domain vs. delete | Wildcard skips ACME; new domain issues HTTP-01 EC-256 cert; pre-existing/shared certs never deleted |
| OPNsense Safety | `configtest` fails after frontend patch | Frontend `linkedActions`/`ssl_certificates` rolled back; `OpnsenseError` raised |
| OPNsense Sync | Site port changed with domain attached | HAProxy Real Server port updated automatically; failures surfaced |
