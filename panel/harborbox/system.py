"""OS, OpenSSH, Supervisor, Caddy, and filesystem management for HarborBox."""

from __future__ import annotations

from collections import deque
import json
import logging
import os
from pathlib import Path
import shutil
import subprocess
from typing import TYPE_CHECKING

from .config import Settings
from .security import ValidationError, safe_resolve_under

if TYPE_CHECKING:
    from .db import Database

log = logging.getLogger("harborbox.system")


STARTER_HTML_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{site_name} — HarborBox</title>
  <style>
    body {{
      font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: #0f172a;
      color: #e2e8f0;
      display: grid;
      place-items: center;
      min-height: 100vh;
      margin: 0;
      padding: 1.5rem;
    }}
    .card {{
      max-width: 640px;
      background: #1e293b;
      border: 1px solid #334155;
      border-radius: 12px;
      padding: 2rem;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.35);
    }}
    h1 {{ margin-top: 0; color: #38bdf8; }}
    code {{
      background: #0f172a;
      padding: 0.15rem 0.45rem;
      border-radius: 6px;
      font-size: 0.92em;
    }}
    ul {{ line-height: 1.7; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>HarborBox Site Ready: {site_name}</h1>
    <p>This site is live on assigned port <code>{port}</code> for user <code>{username}</code>.</p>
    <ul>
      <li>Upload static files via SFTP/SCP to <code>~/sites/{site_name}/public</code></li>
      <li>Or SSH in and deploy a Node.js / Python app, then configure it with <code>site config {site_name} --mode app --cmd "..."</code></li>
    </ul>
  </div>
</body>
</html>
"""


class SystemManager:
    """Manages Linux users, SSH authorized_keys, Caddyfile, and Supervisor configs."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.dry_run = settings.dry_run

    def ensure_directories(self) -> None:
        for d in (
            self.settings.data_dir,
            self.settings.generated_dir,
            self.settings.supervisor_dir,
            self.settings.env_dir,
            self.settings.logs_dir,
            self.settings.ssh_host_keys_dir,
            self.settings.home_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)

    def _run(self, cmd: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
        if self.dry_run:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        proc = subprocess.run(cmd, text=True, capture_output=True, check=False)
        if check and proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()
            raise RuntimeError(f"Command {' '.join(cmd)} failed ({proc.returncode}): {detail}")
        return proc

    def _chmod(self, path: Path, mode: int) -> None:
        if self.dry_run:
            return
        try:
            os.chmod(path, mode)
        except OSError:
            pass

    def _chown(self, path: Path, uid: int, gid: int) -> None:
        if self.dry_run:
            return
        try:
            os.chown(path, uid, gid)
        except (AttributeError, OSError):
            pass

    def user_home(self, username: str) -> Path:
        return self.settings.home_dir / username

    def site_root(self, username: str, site_name: str) -> Path:
        return self.user_home(username) / "sites" / site_name

    @staticmethod
    def program_name(username: str, site_name: str) -> str:
        return f"site_{username}_{site_name}"

    def supervisor_conf_path(self, site_id: int) -> Path:
        return self.settings.supervisor_dir / f"site_{site_id}.conf"

    def env_file_path(self, site_id: int) -> Path:
        return self.settings.env_dir / f"site_{site_id}.json"

    def log_paths(self, site_id: int) -> tuple[Path, Path]:
        return (
            self.settings.logs_dir / f"site_{site_id}.out.log",
            self.settings.logs_dir / f"site_{site_id}.err.log",
        )

    # ---- Linux Users & SSH ----

    def ensure_linux_user(self, user: dict) -> None:
        username = user["username"]
        uid = int(user["linux_uid"])
        home = self.user_home(username)

        if not self.dry_run:
            id_proc = self._run(["id", "-u", username], check=False)
            if id_proc.returncode != 0:
                if not home.exists():
                    self._run(
                        [
                            "useradd",
                            "-m",
                            "-d",
                            home.as_posix(),
                            "-u",
                            str(uid),
                            "-s",
                            "/bin/bash",
                            "-p",
                            user["linux_password_hash"],
                            username,
                        ]
                    )
                else:
                    self._run(
                        [
                            "useradd",
                            "-M",
                            "-d",
                            home.as_posix(),
                            "-u",
                            str(uid),
                            "-s",
                            "/bin/bash",
                            "-p",
                            user["linux_password_hash"],
                            username,
                        ]
                    )
            else:
                self._run(["usermod", "-p", user["linux_password_hash"], username])

        home.mkdir(parents=True, exist_ok=True)
        sites_dir = home / "sites"
        sites_dir.mkdir(parents=True, exist_ok=True)
        self._chown(home, uid, uid)
        self._chmod(home, 0o750)
        self._chown(sites_dir, uid, uid)
        self._chmod(sites_dir, 0o750)

        self.write_user_token_file(user)

    def write_user_token_file(self, user: dict) -> None:
        home = self.user_home(user["username"])
        home.mkdir(parents=True, exist_ok=True)
        uid = int(user["linux_uid"])
        token_path = home / ".harborbox-token"
        token_path.write_text(user["api_token"] + "\n", encoding="utf-8")
        self._chown(token_path, uid, uid)
        self._chmod(token_path, 0o600)

    def update_linux_password(self, username: str, linux_password_hash: str) -> None:
        if not self.dry_run:
            self._run(["usermod", "-p", linux_password_hash, username])

    def delete_linux_user(self, username: str, remove_home: bool = False) -> None:
        if not self.dry_run:
            id_proc = self._run(["id", "-u", username], check=False)
            if id_proc.returncode == 0:
                self._run(["pkill", "-KILL", "-u", username], check=False)
                cmd = ["userdel"]
                if remove_home:
                    cmd.append("-r")
                cmd.append(username)
                self._run(cmd, check=False)

    def sync_ssh_keys(self, user: dict, keys: list[dict]) -> None:
        home = self.user_home(user["username"])
        uid = int(user["linux_uid"])
        ssh_dir = home / ".ssh"
        ssh_dir.mkdir(parents=True, exist_ok=True)
        self._chown(ssh_dir, uid, uid)
        self._chmod(ssh_dir, 0o700)

        auth_keys_path = ssh_dir / "authorized_keys"
        tmp_path = ssh_dir / "authorized_keys.tmp"
        lines = [k["public_key"].strip() for k in keys if k.get("public_key", "").strip()]
        content = ("\n".join(lines) + "\n") if lines else ""
        tmp_path.write_text(content, encoding="utf-8")
        self._chown(tmp_path, uid, uid)
        self._chmod(tmp_path, 0o600)
        tmp_path.replace(auth_keys_path)
        self._chown(auth_keys_path, uid, uid)
        self._chmod(auth_keys_path, 0o600)

    # ---- Site Filesystem & Logs ----

    def ensure_site_dir(self, user: dict, site: dict) -> None:
        username = user["username"]
        uid = int(user["linux_uid"])
        root = self.site_root(username, site["name"])
        public_dir = root / "public"
        public_dir.mkdir(parents=True, exist_ok=True)
        self._chown(root, uid, uid)
        self._chmod(root, 0o750)
        self._chown(public_dir, uid, uid)
        self._chmod(public_dir, 0o750)

        starter = public_dir / "index.html"
        if not starter.exists() and not any(public_dir.iterdir()):
            starter.write_text(
                STARTER_HTML_TEMPLATE.format(
                    site_name=site["name"],
                    port=site["port"],
                    username=username,
                ),
                encoding="utf-8",
            )
            self._chown(starter, uid, uid)
            self._chmod(starter, 0o644)

        out_log, err_log = self.log_paths(int(site["id"]))
        for lp in (out_log, err_log):
            if not lp.exists():
                lp.write_text("", encoding="utf-8")
            self._chown(lp, uid, uid)
            self._chmod(lp, 0o640)

    # ---- Config Generation ----

    def _caddy_admin_address(self) -> str:
        raw = (self.settings.caddy_admin_url or "").strip()
        for prefix in ("http://", "https://"):
            if raw.startswith(prefix):
                raw = raw[len(prefix) :]
                break
        raw = raw.split("/", 1)[0].strip()
        return raw or "127.0.0.1:2019"

    def render_caddyfile(self, static_sites: list[dict]) -> str:
        admin_addr = self._caddy_admin_address()
        blocks = [
            f"{{\n    auto_https off\n    admin {admin_addr}\n}}\n"
        ]
        for site in sorted(static_sites, key=lambda s: int(s["port"])):
            base = self.site_root(site["username"], site["name"])
            static_root = safe_resolve_under(base, site.get("static_dir", "public"))
            out_log, _ = self.log_paths(int(site["id"]))
            lines = [
                f":{int(site['port'])} {{",
                f'    root * "{static_root.as_posix()}"',
                "    encode zstd gzip",
            ]
            if int(site.get("spa_fallback", 0)):
                lines.append("    try_files {path} /index.html")
            lines.extend(
                [
                    "    file_server",
                    "    log {",
                    f'        output file "{out_log.as_posix()}"',
                    "    }",
                    "}",
                ]
            )
            blocks.append("\n".join(lines) + "\n")
        return "\n".join(blocks)

    def write_caddyfile(self, db: "Database") -> Path:
        self.ensure_directories()
        all_sites = db.list_sites()
        static_sites = [s for s in all_sites if s["mode"] == "static"]
        content = self.render_caddyfile(static_sites)
        tmp = self.settings.caddy_file.with_suffix(".tmp")
        tmp.write_text(content, encoding="utf-8")
        tmp.replace(self.settings.caddy_file)
        return self.settings.caddy_file

    def reload_caddy(self) -> None:
        if self.dry_run:
            return
        caddy_bin = shutil.which("caddy") or "/usr/bin/caddy"
        proc = self._run(
            [
                caddy_bin,
                "reload",
                "--address",
                self._caddy_admin_address(),
                "--config",
                self.settings.caddy_file.as_posix(),
                "--adapter",
                "caddyfile",
                "--force",
            ],
            check=False,
        )
        if proc.returncode == 0:
            return

        reload_detail = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
        log.warning("caddy reload failed (%s): %s; restarting caddy via supervisorctl", proc.returncode, reload_detail)
        restart_proc = self._run(
            ["supervisorctl", "-c", self.settings.supervisor_conf, "restart", "caddy"],
            check=False,
        )
        if restart_proc.returncode != 0:
            restart_detail = (restart_proc.stderr or restart_proc.stdout or f"exit code {restart_proc.returncode}").strip()
            log.error("supervisorctl restart caddy failed (%s): %s", restart_proc.returncode, restart_detail)
            raise RuntimeError(
                f"Failed to reload Caddy ({reload_detail}); supervisor restart also failed ({restart_detail})."
            )

    def write_site_env_file(self, user: dict, site: dict) -> Path:
        self.ensure_directories()
        site_id = int(site["id"])
        uid = int(user["linux_uid"])
        base = self.site_root(user["username"], site["name"])
        work_dir = safe_resolve_under(base, site.get("work_dir", "."))

        merged_env = dict(site.get("env") or {})
        merged_env["PORT"] = str(site["port"])
        merged_env["HOST"] = "0.0.0.0"
        merged_env["SITE_NAME"] = site["name"]

        payload = {
            "site_id": site_id,
            "site_name": site["name"],
            "username": user["username"],
            "work_dir": work_dir.as_posix(),
            "command": site.get("start_command", ""),
            "env": merged_env,
        }
        env_path = self.env_file_path(site_id)
        tmp = env_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        self._chown(tmp, uid, uid)
        self._chmod(tmp, 0o600)
        tmp.replace(env_path)
        self._chown(env_path, uid, uid)
        self._chmod(env_path, 0o600)
        return env_path

    def render_supervisor_conf(self, user: dict, site: dict) -> str:
        site_id = int(site["id"])
        username = user["username"]
        prog = self.program_name(username, site["name"])
        base = self.site_root(username, site["name"])
        work_dir = safe_resolve_under(base, site.get("work_dir", "."))
        out_log, err_log = self.log_paths(site_id)
        autostart = "true" if int(site.get("auto_start", 1)) else "false"
        return (
            f"[program:{prog}]\n"
            f"command=/usr/local/bin/harborbox-launch {site_id}\n"
            f"directory={work_dir.as_posix()}\n"
            f"user={username}\n"
            f'environment=HOME="{self.user_home(username).as_posix()}",USER="{username}"\n'
            f"autostart={autostart}\n"
            f"autorestart=true\n"
            f"startsecs=2\n"
            f"stopwaitsecs=10\n"
            f"stopasgroup=true\n"
            f"killasgroup=true\n"
            f"redirect_stderr=false\n"
            f"stdout_logfile={out_log.as_posix()}\n"
            f"stderr_logfile={err_log.as_posix()}\n"
            f"stdout_logfile_maxbytes=10MB\n"
            f"stdout_logfile_backups=3\n"
            f"stderr_logfile_maxbytes=10MB\n"
            f"stderr_logfile_backups=3\n"
        )

    def write_supervisor_conf(self, user: dict, site: dict) -> Path:
        self.ensure_directories()
        conf_path = self.supervisor_conf_path(int(site["id"]))
        content = self.render_supervisor_conf(user, site)
        tmp = conf_path.with_suffix(".tmp")
        tmp.write_text(content, encoding="utf-8")
        tmp.replace(conf_path)
        return conf_path

    def remove_supervisor_conf(self, site_id: int) -> None:
        conf_path = self.supervisor_conf_path(site_id)
        if conf_path.exists():
            conf_path.unlink()

    def supervisor_reread_update(self) -> None:
        if self.dry_run:
            return
        self._run(["supervisorctl", "-c", self.settings.supervisor_conf, "reread"], check=False)
        self._run(["supervisorctl", "-c", self.settings.supervisor_conf, "update"], check=False)

    def sync_all_configs(self, db: "Database", reload_services: bool = True) -> None:
        self.ensure_directories()
        all_sites = db.list_sites()
        users_by_id = {u["id"]: u for u in db.list_users()}
        valid_app_files: set[str] = set()

        for site in all_sites:
            user = users_by_id.get(site["user_id"])
            if not user:
                continue
            self.ensure_site_dir(user, site)
            self.write_site_env_file(user, site)
            if site["mode"] == "app":
                conf_path = self.write_supervisor_conf(user, site)
                valid_app_files.add(conf_path.name)

        # Clean up stale supervisor site_*.conf files
        for existing in self.settings.supervisor_dir.glob("site_*.conf"):
            if existing.name not in valid_app_files:
                existing.unlink()

        self.write_caddyfile(db)
        if reload_services and not self.dry_run:
            self.supervisor_reread_update()
            self.reload_caddy()

    def apply_site_change(
        self,
        db: "Database",
        site: dict,
        prev_mode: str | None = None,
        restart_if_running: bool = True,
    ) -> None:
        user = db.get_user_by_id(int(site["user_id"]))
        if not user:
            raise RuntimeError("Site owner not found.")

        self.ensure_site_dir(user, site)
        self.write_site_env_file(user, site)
        prog = self.program_name(user["username"], site["name"])
        new_mode = site["mode"]

        if prev_mode == "static" and new_mode == "app":
            # Release port from Caddy first, then start Supervisor program
            self.write_caddyfile(db)
            self.reload_caddy()
            self.write_supervisor_conf(user, site)
            self.supervisor_reread_update()
            if restart_if_running or int(site.get("auto_start", 1)):
                self._run(["supervisorctl", "-c", self.settings.supervisor_conf, "restart", prog], check=False)
            return

        if prev_mode == "app" and new_mode == "static":
            # Stop & remove app process first so port is free for Caddy
            self._run(["supervisorctl", "-c", self.settings.supervisor_conf, "stop", prog], check=False)
            self.remove_supervisor_conf(int(site["id"]))
            self.supervisor_reread_update()
            self.write_caddyfile(db)
            self.reload_caddy()
            return

        if new_mode == "static":
            self.remove_supervisor_conf(int(site["id"]))
            self.write_caddyfile(db)
            self.reload_caddy()
        else:
            self.write_supervisor_conf(user, site)
            self.supervisor_reread_update()
            if restart_if_running:
                self._run(["supervisorctl", "-c", self.settings.supervisor_conf, "restart", prog], check=False)

    def remove_site_runtime(self, db: "Database", site: dict) -> None:
        user = db.get_user_by_id(int(site["user_id"]))
        if user:
            prog = self.program_name(user["username"], site["name"])
            if not self.dry_run:
                self._run(["supervisorctl", "-c", self.settings.supervisor_conf, "stop", prog], check=False)
        self.remove_supervisor_conf(int(site["id"]))
        env_path = self.env_file_path(int(site["id"]))
        if env_path.exists():
            env_path.unlink()
        if not self.dry_run:
            self.supervisor_reread_update()
        self.write_caddyfile(db)
        self.reload_caddy()

    def get_supervisor_statuses(self) -> dict[str, dict[str, str]]:
        if self.dry_run:
            return {}
        proc = self._run(["supervisorctl", "-c", self.settings.supervisor_conf, "status"], check=False)
        statuses: dict[str, dict[str, str]] = {}
        for line in (proc.stdout or "").splitlines():
            parts = line.strip().split(None, 2)
            if len(parts) >= 2:
                name, state = parts[0], parts[1]
                detail = parts[2] if len(parts) > 2 else ""
                statuses[name] = {"state": state, "detail": detail}
        return statuses

    def site_status(self, site: dict, supervisor_statuses: dict[str, dict[str, str]] | None = None) -> dict[str, str]:
        if site["mode"] == "static":
            if not self.dry_run:
                statuses = supervisor_statuses if supervisor_statuses is not None else self.get_supervisor_statuses()
                caddy_info = statuses.get("caddy")
                if caddy_info and caddy_info["state"] != "RUNNING":
                    detail = f"Caddy is {caddy_info['state']}"
                    if caddy_info.get("detail"):
                        detail += f" ({caddy_info['detail']})"
                    return {"state": caddy_info["state"], "detail": detail}
            return {"state": "STATIC", "detail": f"Served by Caddy on :{site['port']}"}
        statuses = supervisor_statuses if supervisor_statuses is not None else self.get_supervisor_statuses()
        prog = self.program_name(site["username"], site["name"])
        info = statuses.get(prog)
        if not info:
            return {"state": "DRY_RUN" if self.dry_run else "UNKNOWN", "detail": ""}
        return info

    def control_site(self, site: dict, action: str) -> dict[str, str]:
        if action not in {"start", "stop", "restart"}:
            raise ValidationError("Action must be start, stop, or restart.")
        if site["mode"] != "app":
            raise ValidationError("Static sites are served automatically by Caddy; switch to App mode to manage a process.")
        prog = self.program_name(site["username"], site["name"])
        if not self.dry_run:
            self._run(["supervisorctl", "-c", self.settings.supervisor_conf, action, prog], check=False)
        return self.site_status(site)

    def read_site_logs(self, site: dict, stream: str = "both", lines: int = 100) -> dict[str, str]:
        lines = max(1, min(int(lines), 1000))
        out_path, err_path = self.log_paths(int(site["id"]))
        result: dict[str, str] = {"stdout": "", "stderr": ""}

        def _tail(p: Path) -> str:
            if not p.exists():
                return ""
            with p.open("r", encoding="utf-8", errors="replace") as fh:
                return "".join(deque(fh, maxlen=lines))

        if stream in {"both", "out", "stdout"}:
            result["stdout"] = _tail(out_path)
        if stream in {"both", "err", "stderr"}:
            result["stderr"] = _tail(err_path)
        return result

    def disk_cleanup_user(self, username: str) -> None:
        home = self.user_home(username)
        if home.exists() and self.dry_run:
            shutil.rmtree(home, ignore_errors=True)
