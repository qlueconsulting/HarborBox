# Architecture & Runtime Invariants

## Single-Container Stack

Inside one Docker container (`Dockerfile`, `config/supervisord.conf`, `scripts/entrypoint.sh`):

- **Bootstrap (`panel/harborbox/bootstrap.py`)**: Runs before Supervisord. Creates `/data` and `/home` directories, initializes SQLite schema, seeds initial admin if `count_admins() == 0`, ensures Linux users and `~/.harborbox-token` + `~/.ssh/authorized_keys`, and reconciles Caddy/Supervisor configs.
- **Panel (`uvicorn`, `:8000`)**: FastAPI app serving Web UI and `/api/v1/*` Bearer REST API.
- **OpenSSH + SFTP (`sshd`, host `:2222` → container `:22`)**: Per-user Linux accounts (`uid_start = 2000`) with `/home/<user>/sites/<site>/`.
- **Caddy v2**: Serves all `static` sites on their assigned ports (`auto_https off`), writing logs to `/data/logs/site_<id>.out.log`.
- **Supervisord + `harborbox-launch`**: Runs each `app` site under its owning Linux user via `/data/generated/supervisor/site_<id>.conf` and `/data/generated/env/site_<id>.json`.
- **Persistent volumes**: `/data` (SQLite DB, session secret, SSH host keys, generated configs, logs) and `/home` (user files, venvs, SSH keys, CLI tokens).

## SQLite Schema & Port Pool (`panel/harborbox/db.py`)

WAL mode with `PRAGMA foreign_keys = ON` and additive `CREATE TABLE IF NOT EXISTS` initialization:

- `users`: `id`, `username` (UNIQUE), `role` (`admin`|`user`), `linux_uid` (UNIQUE), `password_hash` (bcrypt), `linux_password_hash` (SHA-512 crypt), `api_token` (UNIQUE), `created_at`
- `ssh_keys`: `id`, `user_id` (FK cascade), `label`, `public_key`, `created_at`
- `sites`: `id`, `user_id` (FK cascade), `name`, `port` (UNIQUE), `mode` (`static`|`app`), `start_command`, `static_dir`, `work_dir`, `spa_fallback`, `auto_start`, `env_json`, `created_at`, `UNIQUE(user_id, name)`
- `app_settings`: `key` (PK), `value`, `updated_at` — **non-secret admin settings only**
- `site_domains`: `id`, `site_id` (FK cascade), `domain` (UNIQUE), `status` (`pending`|`provisioning`|`active`|`error`), `status_detail`, `cert_mode` (`wildcard`|`acme`), `acme_cert_uuid`, `cert_ref_id`, `haproxy_*_uuid`, `last_verified_at`, `last_http_status`, `cert_not_after`, `created_at`, `updated_at`

Port allocation invariants:
- `available_ports()` returns the sorted unused integers in `[port_range_start, port_range_end]`.
- `next_available_port()` returns `available_ports()[0]` or raises `ValidationError` when exhausted.
- `update_site_config(..., port=...)` updates `port` atomically in the same `UPDATE` statement when provided, keeping `port` unchanged when `None`.

## Static vs. App Runtime Invariants (`panel/harborbox/system.py`)

- **Caddy admin endpoint**: `_caddy_admin_address()` extracts `host:port` from `settings.caddy_admin_url` (default `127.0.0.1:2019`). Never hardcode `localhost:2019`.
- **Caddy reload**: `reload_caddy()` invokes `caddy reload --address <addr> --config <Caddyfile> --adapter caddyfile --force`. On non-zero exit, it logs a warning and falls back to `supervisorctl -c <conf> restart caddy`. If both fail, it raises `RuntimeError`.
- **Truthful static status**: When `not self.dry_run`, `site_status()` checks Supervisor's `caddy` state and reports `caddy`'s state (e.g. `FATAL`) instead of masking it as `STATIC`.
- **Mode transition ordering**:
  - `static → app`: regenerate/reload Caddy first (release port), then write Supervisor conf, reread/update, restart.
  - `app → static`: stop Supervisor program and remove conf first (release port), then regenerate/reload Caddy.
- **Site deletion ordering**: `_delete_site_and_cleanup()` removes OPNsense domain resources, stops/removes Supervisor runtime and env JSON, deletes the SQLite row, **then** regenerates and reloads the Caddyfile so deleted static sites disappear from Caddy.
- **App launcher (`scripts/harborbox-launch.py`)**:
  - Protected env keys `PORT`, `HOST`, `SITE_NAME` cannot be overridden by a user's `.env` file or `site env set`.
  - Prepends `<work_dir>/.venv/bin`, `<work_dir>/node_modules/.bin`, and `~/.local/bin` to `PATH`.
  - Supervisor conf sets `environment=HOME="...",USER="..."`, `stopasgroup=true`, and `killasgroup=true`.
- **File preservation**: Port changes, mode switches, and site deletion never delete files under `~/sites/<name>/`.
