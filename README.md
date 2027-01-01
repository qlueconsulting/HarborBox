# HarborBox

**HarborBox** is a single-container, multi-user web hosting platform. It runs inside **one Docker container** on your Linux host and lets you assign dedicated HTTP ports (`8100–8150` by default) to users who publish static websites or Node.js / Python web apps via **SSH, SFTP, SCP, rsync, or VS Code Remote-SSH**.

Every site is served over plain HTTP on its assigned port so your **OPNsense reverse proxy** can terminate TLS with your self-signed certificates in front.

---

## What's Inside the Single Container

- **Web Control Panel (`:8000`)** — FastAPI + SQLite Admin & User self-service UI:
  - **Admins**: create/delete users, reset passwords, manage SSH keys, assign multiple sites/ports per user, move ports, view OPNsense backend table.
  - **Users**: create/manage multiple sites and choose or reassign ports from the available pool, switch between `static` and `app` mode, configure start commands & env vars, start/stop/restart apps, view stdout/stderr logs, manage SSH public keys, and change their password.
- **OpenSSH + SFTP (`:2222` on host → `:22`)** — Per-user Linux accounts (`/home/<user>`) with password + public-key login, SFTP, SCP, rsync, Git-over-SSH, and VS Code Remote-SSH support.
- **Caddy v2** — Serves all `static` sites on their assigned ports (`auto_https off`), with optional SPA fallback (`try_files {path} /index.html`).
- **Supervisord + `harborbox-launch`** — Runs each `app` site under its owning Linux user with crash auto-restart, clean process-group teardown, `.env` support, and automatic `PORT` injection.
- **Runtimes Included** — Node.js 22 LTS (`npm`, `pnpm`), Python 3 (`pip`, `venv`, `uv`), `git`, `rsync`, `sqlite3`, and `build-essential`.
- **`site` CLI** — Pre-installed in `/usr/local/bin/site` so SSH users can run `site ports`, `site create`, `site list`, `site status`, `site config` (including `--port`), `site restart`, `site logs`, `site env`, and `site delete` without `sudo`.

---

## 1. Build the Image in GitHub (GHCR)

1. Push this repository to GitHub (on `main`).
2. GitHub Actions ([`.github/workflows/docker-publish.yml`](.github/workflows/docker-publish.yml)) automatically runs `pytest` and then builds & pushes the image to:
   ```text
   ghcr.io/qlueconsulting/harborbox:latest
   ```
3. If your repository is private, ensure the package visibility in GitHub (`Packages` → `Package settings`) matches your preference, or run `docker login ghcr.io` on your Linux host with a GitHub Personal Access Token (`read:packages`).

---

## 2. Deploy on Your Linux Docker Server

On your Linux host:

```bash
mkdir -p harborbox && cd harborbox
# Copy docker-compose.yml and .env.example from this repo
cp .env.example .env
```

Edit `.env`:
- Set `HARBORBOX_IMAGE=ghcr.io/qlueconsulting/harborbox:latest`
- Set a strong `ADMIN_PASSWORD`
- Optionally set `PUBLIC_HOST` (e.g., `apps.internal.lan` or your Docker host LAN IP)

Start HarborBox:

```bash
docker compose pull
docker compose up -d
```

Check logs & health:

```bash
docker compose logs -f
```

Open the Web UI at `http://<docker-host-ip>:8000` and sign in as your `ADMIN_USER`.

> **Upgrading later:** Since all state lives in `harborbox_data` (`/data`) and `harborbox_home` (`/home`), upgrading to a new GHCR build is just `docker compose pull && docker compose up -d`. `bootstrap.py` automatically recreates all Linux accounts, SSH keys, and site configs on boot.

---

## 3. OPNsense Reverse Proxy Setup

HarborBox intentionally serves every site over **plain HTTP** on its assigned port (`8100–8150`) so OPNsense can handle TLS termination with your self-signed certificate.

1. In HarborBox, open **OPNsense Guide** (`/admin/proxy-guide`) to see the exact `http://<host>:<port>` backend for every assigned site.
2. In OPNsense (HAProxy, Caddy, or Nginx plugin):
   - **Frontend**: Listen on `443` with your self-signed / internal CA certificate and match by hostname (e.g., `site1.user.internal.lan`).
   - **Backend**: Point to `http://<docker-host-ip>:<assigned-port>`.
   - Enable `X-Forwarded-For`, `X-Forwarded-Proto`, and **WebSocket** upgrade headers.
3. *(Optional)* Proxy the HarborBox Web UI (`http://<docker-host-ip>:8000`) through OPNsense as well; if accessed exclusively over HTTPS, set `COOKIE_SECURE=true` in `.env`.

### Automatic ACME + HAProxy Provisioning (Optional)

HarborBox can automatically configure OPNsense **HAProxy** (Real Server, Backend Pool, Host ACL, Rule, Frontend link) and **ACME Client** (reusing a matching wildcard cert or issuing a per-domain **HTTP-01** cert) when users attach a domain/subdomain to a site, then verify live HTTPS connectivity.

1. In OPNsense, go to **System → Access → Groups → +**, create `harborbox-api`, and assign **only** `Services: ACME Client` and `Services: HAProxy`.
2. Go to **System → Access → Users → +**, create `harborbox-bot` (shell `/sbin/nologin`), and assign it only to `harborbox-api`.
3. Re-open `harborbox-bot`, create an **API key**, and add `OPNSENSE_URL`, `OPNSENSE_API_KEY`, and `OPNSENSE_API_SECRET` to HarborBox's `.env` (API key/secret — not the login password).
4. Open **OPNsense Guide** (`/admin/proxy-guide`), click **Test Connection & Load Options**, select your HAProxy HTTPS frontend and ACME HTTP-01 account/validation/automation, and save.
5. Port changes on a site automatically update the corresponding HAProxy Real Server port, and deleting a site cleans up its OPNsense rules (preserving shared/wildcard certificates).

---

## 4. Publishing Websites (User Guide)

### Connect via SFTP or SSH

```bash
# SSH
ssh -p 2222 alice@<docker-host-ip>

# SFTP
sftp -P 2222 alice@<docker-host-ip>
```

Each assigned site has its own directory at `~/sites/<site-name>/`.

### Option A: Static Website (HTML / Vite / React build)
1. Upload your build files (`index.html`, assets) into `~/sites/<site-name>/public/` via SFTP/SCP/rsync.
2. Caddy serves them automatically on your assigned port.
3. For Single Page Apps (React/Vue/Svelte), enable **SPA fallback** in the Web UI or via SSH:
   ```bash
   site config mysite --mode static --static-dir public --spa
   ```

### Option B: Node.js App
1. SSH in and upload/clone your project to `~/sites/myapi/`:
   ```bash
   cd ~/sites/myapi
   npm install
   ```
2. Make sure your server listens on `0.0.0.0` and `process.env.PORT` (HarborBox injects `PORT` automatically):
   ```js
   const port = process.env.PORT || 3000;
   app.listen(port, "0.0.0.0");
   ```
3. Configure and start via Web UI or `site` CLI:
   ```bash
   site config myapi --mode app --cmd "node server.js"
   site logs myapi -f
   ```

### Option C: Python App (FastAPI / Flask / Django)
1. SSH in and create a virtualenv inside your site directory:
   ```bash
   cd ~/sites/pyapp
   uv venv .venv && source .venv/bin/activate
   uv pip install fastapi uvicorn
   ```
2. Configure and start (`harborbox-launch` automatically puts `.venv/bin` on `PATH` and injects `$PORT`):
   ```bash
   site config pyapp --mode app --cmd "uvicorn main:app --host 0.0.0.0 --port \$PORT"
   site status pyapp
   ```

---

## Local Development & Tests

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows:     .\.venv\Scripts\activate
pip install -r panel/requirements.txt
pytest -v
```
