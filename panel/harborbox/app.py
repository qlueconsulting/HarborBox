"""FastAPI Web UI and REST API for HarborBox."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any
from urllib.parse import quote

from fastapi import Depends, FastAPI, Form, Header, HTTPException, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from .bootstrap import run_bootstrap
from .config import Settings
from .db import Database
from .opnsense import (
    KEY_ACME_ACCOUNT_UUID,
    KEY_ACME_AUTOMATION_UUID,
    KEY_ACME_VALIDATION_UUID,
    KEY_BACKEND_HOST,
    KEY_BLOCKED_DOMAINS,
    KEY_FRONTEND_UUID,
    OpnsenseError,
    OpnsenseManager,
)
from .security import (
    SessionManager,
    ValidationError,
    generate_api_token,
    generate_ssh_keypair,
    hash_linux_password,
    hash_panel_password,
    validate_domain,
    validate_env_key,
    validate_env_value,
    validate_port,
    validate_rel_subpath,
    validate_site_name,
    validate_ssh_public_key,
    validate_start_command,
    validate_username,
    verify_panel_password,
)
from .system import SystemManager

PACKAGE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = PACKAGE_DIR / "templates"
STATIC_DIR = PACKAGE_DIR / "static"

SESSION_COOKIE_NAME = "harborbox_session"
FLASH_COOKIE_NAME = "harborbox_flash"


class SiteCreatePayload(BaseModel):
    name: str
    port: int | None = None
    mode: str = "static"
    start_command: str = ""
    static_dir: str = "public"
    work_dir: str = "."
    spa_fallback: bool = False
    auto_start: bool = True


class SiteConfigPatch(BaseModel):
    port: int | None = None
    mode: str | None = None
    start_command: str | None = None
    static_dir: str | None = None
    work_dir: str | None = None
    spa_fallback: bool | None = None
    auto_start: bool | None = None


class EnvValuePut(BaseModel):
    value: str


class DomainCreatePayload(BaseModel):
    domain: str
    wait: bool = True


def _redirect(url: str, flash_msg: str | None = None, flash_kind: str = "ok") -> RedirectResponse:
    resp = RedirectResponse(url=url, status_code=status.HTTP_303_SEE_OTHER)
    if flash_msg:
        payload = json.dumps({"kind": flash_kind, "msg": flash_msg})
        resp.set_cookie(FLASH_COOKIE_NAME, quote(payload), max_age=30, httponly=True, samesite="lax")
    return resp


def _pop_flash(request: Request) -> dict[str, str] | None:
    raw = request.cookies.get(FLASH_COOKIE_NAME)
    if not raw:
        return None
    try:
        from urllib.parse import unquote

        data = json.loads(unquote(raw))
        if isinstance(data, dict) and "msg" in data:
            return {"kind": str(data.get("kind", "ok")), "msg": str(data["msg"])}
    except Exception:
        return None
    return None


def create_app(settings: Settings | None = None, bootstrap_on_start: bool = False) -> FastAPI:
    cfg = settings or Settings.from_env()
    sys_mgr = SystemManager(cfg)
    sys_mgr.ensure_directories()
    secret = cfg.resolve_session_secret()
    db = Database(cfg.db_path, cfg)
    db.init_schema()
    if bootstrap_on_start:
        run_bootstrap(cfg)

    sessions = SessionManager(secret)
    opnsense_mgr = OpnsenseManager(cfg, db)
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

    app = FastAPI(title="HarborBox", version="0.1.0", docs_url=None, redoc_url=None)
    app.state.settings = cfg
    app.state.db = db
    app.state.sys = sys_mgr
    app.state.sessions = sessions
    app.state.opnsense = opnsense_mgr

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    # ---- Helpers ----

    def _current_session_user(request: Request) -> tuple[dict | None, str | None]:
        token = request.cookies.get(SESSION_COOKIE_NAME)
        parsed = sessions.parse_session_token(token)
        if not parsed:
            return None, None
        user = db.get_user_by_id(int(parsed["uid"]))
        if not user:
            return None, None
        return user, str(parsed["nonce"])

    def _require_web_user(request: Request) -> tuple[dict, str]:
        user, nonce = _current_session_user(request)
        if not user or not nonce:
            raise HTTPException(status_code=status.HTTP_303_SEE_OTHER, headers={"Location": "/login"})
        return user, nonce

    def _require_admin_user(request: Request) -> tuple[dict, str]:
        user, nonce = _require_web_user(request)
        if user["role"] != "admin":
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrator access required.")
        return user, nonce

    def _verify_csrf(nonce: str, csrf_token: str | None) -> None:
        if not sessions.verify_csrf(nonce, csrf_token):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or missing CSRF token.")

    def _can_access_site(user: dict, site: dict) -> bool:
        return user["role"] == "admin" or int(site["user_id"]) == int(user["id"])

    def _render(request: Request, template_name: str, ctx: dict[str, Any], status_code: int = 200) -> HTMLResponse:
        user, nonce = _current_session_user(request)
        flash = _pop_flash(request)
        host_display = cfg.public_host or request.url.hostname or "localhost"
        full_ctx = {
            "request": request,
            "current_user": user,
            "csrf_token": sessions.csrf_token_for(nonce) if nonce else "",
            "flash": flash,
            "settings": cfg,
            "host_display": host_display,
            **ctx,
        }
        resp = templates.TemplateResponse(request, template_name, full_ctx, status_code=status_code)
        if flash is not None:
            resp.delete_cookie(FLASH_COOKIE_NAME)
        return resp

    def _require_bearer_user(authorization: str | None = Header(default=None)) -> dict:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing Bearer token.")
        token = authorization[len("Bearer ") :].strip()
        if not token:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Empty Bearer token.")
        user = db.get_user_by_token(token)
        if not user:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API token.")
        return user

    def _enrich_sites(sites: list[dict]) -> list[dict]:
        sup_statuses = sys_mgr.get_supervisor_statuses()
        all_domains = db.list_all_domains()
        domains_by_site: dict[int, list[dict]] = {}
        for d in all_domains:
            domains_by_site.setdefault(int(d["site_id"]), []).append(d)
        enriched = []
        for s in sites:
            item = dict(s)
            item["status"] = sys_mgr.site_status(s, sup_statuses)
            item["program_name"] = sys_mgr.program_name(s["username"], s["name"])
            item["domains"] = domains_by_site.get(int(s["id"]), [])
            enriched.append(item)
        return enriched

    def _create_site_for_owner(
        owner_id: int,
        name: str,
        port_raw: int | str | None,
        mode: str,
        start_command: str,
        static_dir: str,
        work_dir: str,
        spa_fallback: bool,
        auto_start: bool,
    ) -> dict:
        clean_name = validate_site_name(name)
        clean_mode = (mode or "static").strip().lower()
        if clean_mode not in {"static", "app"}:
            raise ValidationError("Mode must be 'static' or 'app'.")
        if isinstance(port_raw, str):
            stripped = port_raw.strip()
            assigned_port = validate_port(stripped, cfg) if stripped else db.next_available_port()
        elif port_raw is not None:
            assigned_port = validate_port(port_raw, cfg)
        else:
            assigned_port = db.next_available_port()
        clean_cmd = validate_start_command(start_command, clean_mode)
        clean_static = validate_rel_subpath(static_dir, "static_dir", default="public")
        clean_work = validate_rel_subpath(work_dir, "work_dir", default=".")
        site = db.create_site(
            user_id=owner_id,
            name=clean_name,
            port=assigned_port,
            mode=clean_mode,
            start_command=clean_cmd,
            static_dir=clean_static,
            work_dir=clean_work,
            spa_fallback=spa_fallback,
            auto_start=auto_start,
        )
        sys_mgr.apply_site_change(db, site, prev_mode=None, restart_if_running=True)
        return site

    def _delete_site_and_cleanup(site: dict) -> list[str]:
        opnsense_errors = opnsense_mgr.remove_all_domains_for_site(int(site["id"]))
        sys_mgr.remove_site_runtime(db, site)
        db.delete_site(int(site["id"]))
        sys_mgr.write_caddyfile(db)
        sys_mgr.reload_caddy()
        return opnsense_errors

    def _safe_domain_next_url(next_url: str, site_id: int, default_url: str) -> str:
        candidate = (next_url or "").strip()
        allowed = {"/", "/admin/sites", "/admin/proxy-guide", f"/sites/{site_id}"}
        return candidate if candidate in allowed else default_url

    def _validate_optional_initial_domain(raw_domain: str) -> str:
        cleaned = (raw_domain or "").strip()
        if not cleaned:
            return ""
        opnsense_cfg = opnsense_mgr.get_config()
        if not opnsense_cfg.ready_for_routing:
            raise ValidationError("OPNsense automatic domain provisioning is not configured yet.")
        clean_domain = validate_domain(cleaned, opnsense_cfg.blocked_domain_set)
        if db.get_domain_by_name(clean_domain):
            raise ValidationError(f"Domain '{clean_domain}' is already assigned to a site.")
        return clean_domain

    def _queue_site_domain(site_id: int, clean_domain: str) -> dict:
        rec = db.create_site_domain(site_id, clean_domain)
        db.update_site_domain(
            int(rec["id"]),
            status="provisioning",
            status_detail="Queued OPNsense certificate & HAProxy configuration...",
        )
        opnsense_mgr.provision_domain_async(int(rec["id"]))
        return rec

    # ---- Health ----

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    # ---- Auth ----

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request):
        user, _ = _current_session_user(request)
        if user:
            return _redirect("/")
        return _render(request, "login.html", {"error": None})

    @app.post("/login")
    def login_submit(request: Request, username: str = Form(""), password: str = Form("")):
        cleaned_user = username.strip().lower()
        user = db.get_user_by_username(cleaned_user)
        if not user or not verify_panel_password(password, user["password_hash"]):
            return _render(
                request,
                "login.html",
                {"error": "Invalid username or password.", "entered_username": cleaned_user},
                status_code=401,
            )
        token = sessions.create_session_token(int(user["id"]))
        resp = _redirect("/", f"Signed in as {user['username']}.")
        resp.set_cookie(
            SESSION_COOKIE_NAME,
            token,
            max_age=sessions.max_age_seconds,
            httponly=True,
            samesite="lax",
            secure=cfg.cookie_secure,
        )
        return resp

    @app.post("/logout")
    def logout(request: Request, csrf_token: str = Form("")):
        user, nonce = _require_web_user(request)
        _verify_csrf(nonce, csrf_token)
        resp = _redirect("/login", f"Signed out ({user['username']}).")
        resp.delete_cookie(SESSION_COOKIE_NAME)
        return resp

    # ---- Dashboard ----

    @app.get("/", response_class=HTMLResponse)
    def dashboard(request: Request):
        user, _ = _current_session_user(request)
        if not user:
            return _redirect("/login")

        my_sites = _enrich_sites(db.list_sites(user_id=int(user["id"])))
        my_domains = [d for s in my_sites for d in s.get("domains", [])]
        all_sites = _enrich_sites(db.list_sites()) if user["role"] == "admin" else []
        users = db.list_users() if user["role"] == "admin" else []
        available_ports = db.available_ports()
        suggested_port = available_ports[0] if available_ports else None
        total_ports = cfg.port_range_end - cfg.port_range_start + 1
        used_ports = total_ports - len(available_ports)
        opnsense_cfg = opnsense_mgr.get_config()
        return _render(
            request,
            "dashboard.html",
            {
                "my_sites": my_sites,
                "my_domains": my_domains,
                "all_sites": all_sites,
                "users": users,
                "available_ports": available_ports,
                "suggested_port": suggested_port,
                "total_ports": total_ports,
                "used_ports": used_ports,
                "opnsense_cfg": opnsense_cfg,
            },
        )

    # ---- Site Detail & Actions ----

    @app.post("/sites/create")
    def user_create_site(
        request: Request,
        csrf_token: str = Form(""),
        name: str = Form(...),
        port: str = Form(""),
        mode: str = Form("static"),
        start_command: str = Form(""),
        static_dir: str = Form("public"),
        work_dir: str = Form("."),
        spa_fallback: str | None = Form(None),
        auto_start: str | None = Form(None),
        auto_start_present: str = Form(""),
        domain: str = Form(""),
    ):
        user, nonce = _require_web_user(request)
        _verify_csrf(nonce, csrf_token)
        auto_start_val = (auto_start is not None) if auto_start_present else True
        try:
            clean_domain = _validate_optional_initial_domain(domain)
            site = _create_site_for_owner(
                owner_id=int(user["id"]),
                name=name,
                port_raw=port,
                mode=mode,
                start_command=start_command,
                static_dir=static_dir,
                work_dir=work_dir,
                spa_fallback=spa_fallback is not None,
                auto_start=auto_start_val,
            )
            if clean_domain:
                _queue_site_domain(int(site["id"]), clean_domain)
        except (ValidationError, ValueError, RuntimeError) as exc:
            return _redirect("/", str(exc), flash_kind="err")
        msg = f"Created site '{site['name']}' on port {site['port']}."
        if clean_domain:
            msg += f" Provisioning '{clean_domain}' via OPNsense."
        return _redirect(f"/sites/{site['id']}", msg)

    @app.get("/sites/{site_id}", response_class=HTMLResponse)
    def site_detail(request: Request, site_id: int):
        user, _ = _require_web_user(request)
        site = db.get_site_by_id(site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found.")
        if not _can_access_site(user, site):
            raise HTTPException(status_code=403, detail="You do not own this site.")

        site_status = sys_mgr.site_status(site)
        logs = sys_mgr.read_site_logs(site, stream="both", lines=150)
        free_ports = db.available_ports()
        selectable_ports = sorted({int(site["port"]), *free_ports})
        domains = db.list_domains_for_site(site_id)
        opnsense_cfg = opnsense_mgr.get_config()
        return _render(
            request,
            "site_detail.html",
            {
                "site": site,
                "site_status": site_status,
                "logs": logs,
                "program_name": sys_mgr.program_name(site["username"], site["name"]),
                "available_ports": free_ports,
                "selectable_ports": selectable_ports,
                "domains": domains,
                "opnsense_cfg": opnsense_cfg,
            },
        )

    @app.post("/sites/{site_id}/config")
    def site_update_config(
        request: Request,
        site_id: int,
        csrf_token: str = Form(""),
        port: str | None = Form(None),
        mode: str = Form(...),
        start_command: str = Form(""),
        static_dir: str = Form("public"),
        work_dir: str = Form("."),
        spa_fallback: str | None = Form(None),
        auto_start: str | None = Form(None),
    ):
        user, nonce = _require_web_user(request)
        _verify_csrf(nonce, csrf_token)
        site = db.get_site_by_id(site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found.")
        if not _can_access_site(user, site):
            raise HTTPException(status_code=403, detail="You do not own this site.")

        try:
            new_port = validate_port(port.strip(), cfg) if (port is not None and port.strip() != "") else None
            clean_mode = mode.strip().lower()
            if clean_mode not in {"static", "app"}:
                raise ValidationError("Mode must be 'static' or 'app'.")
            clean_cmd = validate_start_command(start_command, clean_mode)
            clean_static = validate_rel_subpath(static_dir, "static_dir", default="public")
            clean_work = validate_rel_subpath(work_dir, "work_dir", default=".")
            prev_mode = site["mode"]
            prev_port = int(site["port"])
            updated = db.update_site_config(
                site_id=site_id,
                mode=clean_mode,
                start_command=clean_cmd,
                static_dir=clean_static,
                work_dir=clean_work,
                spa_fallback=spa_fallback is not None,
                auto_start=auto_start is not None,
                port=new_port,
            )
            sys_mgr.apply_site_change(db, updated, prev_mode=prev_mode, restart_if_running=True)
        except (ValidationError, ValueError, RuntimeError) as exc:
            return _redirect(f"/sites/{site_id}", str(exc), flash_kind="err")
        if int(updated["port"]) != prev_port:
            sync_errors = opnsense_mgr.sync_site_port_change(site_id, int(updated["port"]))
            if sync_errors:
                return _redirect(
                    f"/sites/{site_id}",
                    f"Site moved to port {updated['port']}, but OPNsense HAProxy sync failed: {'; '.join(sync_errors)}",
                    flash_kind="err",
                )
            return _redirect(
                f"/sites/{site_id}",
                f"Updated configuration for '{site['name']}' (now serving on port {updated['port']}).",
            )
        return _redirect(f"/sites/{site_id}", f"Updated configuration for '{site['name']}'.")

    @app.post("/domains/add")
    def domains_add(
        request: Request,
        csrf_token: str = Form(""),
        site_id: int = Form(...),
        domain: str = Form(...),
        next_url: str = Form("/"),
    ):
        user, nonce = _require_web_user(request)
        _verify_csrf(nonce, csrf_token)
        site = db.get_site_by_id(site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found.")
        if not _can_access_site(user, site):
            raise HTTPException(status_code=403, detail="You do not own this site.")

        target_url = _safe_domain_next_url(next_url, site_id, "/")
        opnsense_cfg = opnsense_mgr.get_config()
        if not opnsense_cfg.ready_for_routing:
            return _redirect(
                target_url,
                "OPNsense automatic domain provisioning is not configured yet. Ask an administrator to configure OPNsense Guide.",
                flash_kind="err",
            )
        try:
            clean_domain = validate_domain(domain, opnsense_cfg.blocked_domain_set)
            _queue_site_domain(site_id, clean_domain)
        except ValidationError as exc:
            return _redirect(target_url, str(exc), flash_kind="err")
        return _redirect(
            target_url,
            f"Provisioning '{clean_domain}' for '{site['name']}' via OPNsense ACME & HAProxy.",
        )

    @app.post("/sites/{site_id}/domains/add")
    def site_domain_add(
        request: Request,
        site_id: int,
        csrf_token: str = Form(""),
        domain: str = Form(...),
    ):
        user, nonce = _require_web_user(request)
        _verify_csrf(nonce, csrf_token)
        site = db.get_site_by_id(site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found.")
        if not _can_access_site(user, site):
            raise HTTPException(status_code=403, detail="You do not own this site.")

        opnsense_cfg = opnsense_mgr.get_config()
        if not opnsense_cfg.ready_for_routing:
            return _redirect(
                f"/sites/{site_id}",
                "OPNsense automatic domain provisioning is not configured yet. Ask an administrator to configure OPNsense Guide.",
                flash_kind="err",
            )
        try:
            clean_domain = validate_domain(domain, opnsense_cfg.blocked_domain_set)
            _queue_site_domain(site_id, clean_domain)
        except ValidationError as exc:
            return _redirect(f"/sites/{site_id}", str(exc), flash_kind="err")
        return _redirect(
            f"/sites/{site_id}",
            f"Provisioning '{clean_domain}' via OPNsense ACME & HAProxy. Status will update automatically.",
        )

    @app.get("/sites/{site_id}/domains/status")
    def site_domains_status(request: Request, site_id: int):
        user, _ = _require_web_user(request)
        site = db.get_site_by_id(site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found.")
        if not _can_access_site(user, site):
            raise HTTPException(status_code=403, detail="You do not own this site.")
        return JSONResponse({"domains": db.list_domains_for_site(site_id)})

    @app.post("/sites/{site_id}/domains/{domain_id}/verify")
    def site_domain_verify(
        request: Request,
        site_id: int,
        domain_id: int,
        csrf_token: str = Form(""),
        next_url: str = Form(""),
    ):
        user, nonce = _require_web_user(request)
        _verify_csrf(nonce, csrf_token)
        site = db.get_site_by_id(site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found.")
        if not _can_access_site(user, site):
            raise HTTPException(status_code=403, detail="You do not own this site.")
        target_url = _safe_domain_next_url(next_url, site_id, f"/sites/{site_id}")
        rec = db.get_domain_by_id(domain_id)
        if not rec or int(rec["site_id"]) != site_id:
            return _redirect(target_url, "Domain not found.", flash_kind="err")
        updated = opnsense_mgr.verify_domain(domain_id)
        kind = "ok" if updated["status"] == "active" else "err"
        return _redirect(target_url, f"{updated['domain']}: {updated['status_detail']}", flash_kind=kind)

    @app.post("/sites/{site_id}/domains/{domain_id}/retry")
    def site_domain_retry(
        request: Request,
        site_id: int,
        domain_id: int,
        csrf_token: str = Form(""),
        next_url: str = Form(""),
    ):
        user, nonce = _require_web_user(request)
        _verify_csrf(nonce, csrf_token)
        site = db.get_site_by_id(site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found.")
        if not _can_access_site(user, site):
            raise HTTPException(status_code=403, detail="You do not own this site.")
        target_url = _safe_domain_next_url(next_url, site_id, f"/sites/{site_id}")
        rec = db.get_domain_by_id(domain_id)
        if not rec or int(rec["site_id"]) != site_id:
            return _redirect(target_url, "Domain not found.", flash_kind="err")
        db.update_site_domain(
            domain_id,
            status="provisioning",
            status_detail="Retrying OPNsense certificate & HAProxy provisioning...",
        )
        opnsense_mgr.provision_domain_async(domain_id)
        return _redirect(target_url, f"Retrying OPNsense provisioning for '{rec['domain']}'.")

    @app.post("/sites/{site_id}/domains/{domain_id}/delete")
    def site_domain_delete(
        request: Request,
        site_id: int,
        domain_id: int,
        csrf_token: str = Form(""),
        next_url: str = Form(""),
    ):
        user, nonce = _require_web_user(request)
        _verify_csrf(nonce, csrf_token)
        site = db.get_site_by_id(site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found.")
        if not _can_access_site(user, site):
            raise HTTPException(status_code=403, detail="You do not own this site.")
        target_url = _safe_domain_next_url(next_url, site_id, f"/sites/{site_id}")
        rec = db.get_domain_by_id(domain_id)
        if not rec or int(rec["site_id"]) != site_id:
            return _redirect(target_url, "Domain not found.", flash_kind="err")
        try:
            opnsense_mgr.remove_domain(domain_id)
        except OpnsenseError as exc:
            return _redirect(target_url, f"Failed removing '{rec['domain']}' from OPNsense: {exc}", flash_kind="err")
        return _redirect(target_url, f"Removed domain '{rec['domain']}'.")

    @app.post("/sites/{site_id}/delete")
    def site_delete(request: Request, site_id: int, csrf_token: str = Form("")):
        user, nonce = _require_web_user(request)
        _verify_csrf(nonce, csrf_token)
        site = db.get_site_by_id(site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found.")
        if not _can_access_site(user, site):
            raise HTTPException(status_code=403, detail="You do not own this site.")

        _delete_site_and_cleanup(site)
        return _redirect("/", f"Removed site '{site['name']}' (port {site['port']}). User files on disk were preserved.")

    @app.post("/sites/{site_id}/action")
    def site_action(
        request: Request,
        site_id: int,
        csrf_token: str = Form(""),
        action: str = Form(...),
    ):
        user, nonce = _require_web_user(request)
        _verify_csrf(nonce, csrf_token)
        site = db.get_site_by_id(site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found.")
        if not _can_access_site(user, site):
            raise HTTPException(status_code=403, detail="You do not own this site.")

        try:
            sys_mgr.control_site(site, action.strip().lower())
        except ValidationError as exc:
            return _redirect(f"/sites/{site_id}", str(exc), flash_kind="err")
        return _redirect(f"/sites/{site_id}", f"Executed '{action}' on '{site['name']}'.")

    @app.post("/sites/{site_id}/env/set")
    def site_env_set(
        request: Request,
        site_id: int,
        csrf_token: str = Form(""),
        key: str = Form(...),
        value: str = Form(""),
    ):
        user, nonce = _require_web_user(request)
        _verify_csrf(nonce, csrf_token)
        site = db.get_site_by_id(site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found.")
        if not _can_access_site(user, site):
            raise HTTPException(status_code=403, detail="You do not own this site.")

        try:
            clean_key = validate_env_key(key)
            clean_val = validate_env_value(value)
            env_dict = dict(site.get("env") or {})
            env_dict[clean_key] = clean_val
            updated = db.set_site_env(site_id, env_dict)
            owner = db.get_user_by_id(int(updated["user_id"]))
            assert owner is not None
            sys_mgr.write_site_env_file(owner, updated)
        except ValidationError as exc:
            return _redirect(f"/sites/{site_id}", str(exc), flash_kind="err")
        return _redirect(f"/sites/{site_id}", f"Saved environment variable {clean_key}. Restart app to apply.")

    @app.post("/sites/{site_id}/env/delete")
    def site_env_delete(
        request: Request,
        site_id: int,
        csrf_token: str = Form(""),
        key: str = Form(...),
    ):
        user, nonce = _require_web_user(request)
        _verify_csrf(nonce, csrf_token)
        site = db.get_site_by_id(site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found.")
        if not _can_access_site(user, site):
            raise HTTPException(status_code=403, detail="You do not own this site.")

        env_dict = dict(site.get("env") or {})
        env_dict.pop(key, None)
        updated = db.set_site_env(site_id, env_dict)
        owner = db.get_user_by_id(int(updated["user_id"]))
        assert owner is not None
        sys_mgr.write_site_env_file(owner, updated)
        return _redirect(f"/sites/{site_id}", f"Removed environment variable {key}.")

    @app.get("/sites/{site_id}/logs")
    def site_logs_json(request: Request, site_id: int, lines: int = 150):
        user, _ = _require_web_user(request)
        site = db.get_site_by_id(site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found.")
        if not _can_access_site(user, site):
            raise HTTPException(status_code=403, detail="You do not own this site.")
        return JSONResponse(sys_mgr.read_site_logs(site, stream="both", lines=lines))

    # ---- User Self-Service Account ----

    @app.get("/account", response_class=HTMLResponse)
    def account_page(request: Request):
        user, _ = _require_web_user(request)
        keys = db.list_ssh_keys_for_user(int(user["id"]))
        return _render(request, "account.html", {"ssh_keys": keys})

    @app.post("/account/password")
    def account_change_password(
        request: Request,
        csrf_token: str = Form(""),
        current_password: str = Form(...),
        new_password: str = Form(...),
        confirm_password: str = Form(...),
    ):
        user, nonce = _require_web_user(request)
        _verify_csrf(nonce, csrf_token)
        if not verify_panel_password(current_password, user["password_hash"]):
            return _redirect("/account", "Current password is incorrect.", flash_kind="err")
        if new_password != confirm_password:
            return _redirect("/account", "New passwords do not match.", flash_kind="err")
        try:
            p_hash = hash_panel_password(new_password)
            l_hash = hash_linux_password(new_password, dry_run=cfg.dry_run)
        except ValidationError as exc:
            return _redirect("/account", str(exc), flash_kind="err")
        db.update_user_passwords(int(user["id"]), p_hash, l_hash)
        sys_mgr.update_linux_password(user["username"], l_hash)
        return _redirect("/account", "Updated Web UI & SSH/SFTP password.")

    @app.post("/account/ssh-keys/add")
    def account_add_ssh_key(
        request: Request,
        csrf_token: str = Form(""),
        label: str = Form("default"),
        public_key: str = Form(...),
    ):
        user, nonce = _require_web_user(request)
        _verify_csrf(nonce, csrf_token)
        try:
            clean_key = validate_ssh_public_key(public_key)
        except ValidationError as exc:
            return _redirect("/account", str(exc), flash_kind="err")
        db.add_ssh_key(int(user["id"]), label, clean_key)
        keys = db.list_ssh_keys_for_user(int(user["id"]))
        sys_mgr.sync_ssh_keys(user, keys)
        return _redirect("/account", "SSH public key added.")

    @app.post("/account/ssh-keys/{key_id}/delete")
    def account_delete_ssh_key(request: Request, key_id: int, csrf_token: str = Form("")):
        user, nonce = _require_web_user(request)
        _verify_csrf(nonce, csrf_token)
        if db.delete_ssh_key(key_id, user_id=int(user["id"])):
            keys = db.list_ssh_keys_for_user(int(user["id"]))
            sys_mgr.sync_ssh_keys(user, keys)
            return _redirect("/account", "SSH public key removed.")
        return _redirect("/account", "SSH key not found.", flash_kind="err")

    @app.post("/account/token/rotate")
    def account_rotate_token(request: Request, csrf_token: str = Form("")):
        user, nonce = _require_web_user(request)
        _verify_csrf(nonce, csrf_token)
        new_token = generate_api_token()
        db.update_user_token(int(user["id"]), new_token)
        updated_user = db.get_user_by_id(int(user["id"]))
        assert updated_user is not None
        sys_mgr.write_user_token_file(updated_user)
        return _redirect("/account", "Rotated CLI API token and updated ~/.harborbox-token.")

    # ---- Admin: Users ----

    def _load_admin_users_with_keys() -> list[dict]:
        users = db.list_users()
        users_with_keys = []
        for u in users:
            entry = dict(u)
            entry["ssh_keys"] = db.list_ssh_keys_for_user(int(u["id"]))
            users_with_keys.append(entry)
        return users_with_keys

    @app.get("/admin/users", response_class=HTMLResponse)
    def admin_users_page(request: Request):
        _require_admin_user(request)
        return _render(request, "admin_users.html", {"users": _load_admin_users_with_keys(), "generated_key": None})

    @app.post("/admin/ssh-keys/generate", response_class=HTMLResponse)
    def admin_generate_ssh_key(
        request: Request,
        csrf_token: str = Form(""),
        user_id: str = Form(""),
        label: str = Form("admin-generated"),
        key_type: str = Form("ed25519"),
        passphrase: str = Form(""),
    ):
        _, nonce = _require_admin_user(request)
        _verify_csrf(nonce, csrf_token)

        target: dict | None = None
        if user_id.strip():
            try:
                target_id = int(user_id.strip())
            except ValueError:
                return _redirect("/admin/users", "Invalid user selection.", flash_kind="err")
            target = db.get_user_by_id(target_id)
            if not target:
                return _redirect("/admin/users", "Selected user not found.", flash_kind="err")

        clean_label = (label or "admin-generated").strip()[:64] or "admin-generated"
        comment = f"{target['username']}@harborbox" if target else "harborbox"
        try:
            keypair = generate_ssh_keypair(key_type=key_type, comment=comment, passphrase=passphrase)
        except ValidationError as exc:
            return _redirect("/admin/users", str(exc), flash_kind="err")

        if target is not None:
            db.add_ssh_key(int(target["id"]), clean_label, keypair["public_key"])
            sys_mgr.sync_ssh_keys(target, db.list_ssh_keys_for_user(int(target["id"])))

        safe_label = re.sub(r"[^a-z0-9_-]+", "-", clean_label.lower()).strip("-") or "key"
        filename = (
            f"id_{keypair['key_type']}_{target['username']}_{safe_label}"
            if target is not None
            else f"id_{keypair['key_type']}_{safe_label}"
        )

        generated_key = {
            "username": target["username"] if target is not None else "",
            "label": clean_label,
            "key_type": keypair["key_type"],
            "fingerprint": keypair["fingerprint"],
            "public_key": keypair["public_key"],
            "private_key": keypair["private_key"],
            "filename": filename,
            "assigned": target is not None,
            "has_passphrase": bool(passphrase),
        }
        resp = _render(
            request,
            "admin_users.html",
            {"users": _load_admin_users_with_keys(), "generated_key": generated_key},
        )
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Pragma"] = "no-cache"
        return resp

    @app.post("/admin/users/create")
    def admin_create_user(
        request: Request,
        csrf_token: str = Form(""),
        username: str = Form(...),
        role: str = Form("user"),
        password: str = Form(...),
        ssh_public_key: str = Form(""),
    ):
        _, nonce = _require_admin_user(request)
        _verify_csrf(nonce, csrf_token)
        try:
            clean_user = validate_username(username)
            clean_role = role.strip().lower()
            if clean_role not in {"admin", "user"}:
                raise ValidationError("Role must be 'admin' or 'user'.")
            p_hash = hash_panel_password(password)
            l_hash = hash_linux_password(password, dry_run=cfg.dry_run)
            clean_key = validate_ssh_public_key(ssh_public_key) if ssh_public_key.strip() else ""
            created = db.create_user(
                username=clean_user,
                role=clean_role,
                password_hash=p_hash,
                linux_password_hash=l_hash,
                api_token=generate_api_token(),
            )
            sys_mgr.ensure_linux_user(created)
            if clean_key:
                db.add_ssh_key(int(created["id"]), "initial", clean_key)
                sys_mgr.sync_ssh_keys(created, db.list_ssh_keys_for_user(int(created["id"])))
        except ValidationError as exc:
            return _redirect("/admin/users", str(exc), flash_kind="err")
        return _redirect("/admin/users", f"Created user '{clean_user}' (UID {created['linux_uid']}).")

    @app.post("/admin/users/{user_id}/password")
    def admin_reset_user_password(
        request: Request,
        user_id: int,
        csrf_token: str = Form(""),
        new_password: str = Form(...),
    ):
        _, nonce = _require_admin_user(request)
        _verify_csrf(nonce, csrf_token)
        target = db.get_user_by_id(user_id)
        if not target:
            return _redirect("/admin/users", "User not found.", flash_kind="err")
        try:
            p_hash = hash_panel_password(new_password)
            l_hash = hash_linux_password(new_password, dry_run=cfg.dry_run)
        except ValidationError as exc:
            return _redirect("/admin/users", str(exc), flash_kind="err")
        db.update_user_passwords(user_id, p_hash, l_hash)
        sys_mgr.update_linux_password(target["username"], l_hash)
        return _redirect("/admin/users", f"Reset password for '{target['username']}'.")

    @app.post("/admin/users/{user_id}/ssh-keys/add")
    def admin_add_user_ssh_key(
        request: Request,
        user_id: int,
        csrf_token: str = Form(""),
        label: str = Form("admin-added"),
        public_key: str = Form(...),
    ):
        _, nonce = _require_admin_user(request)
        _verify_csrf(nonce, csrf_token)
        target = db.get_user_by_id(user_id)
        if not target:
            return _redirect("/admin/users", "User not found.", flash_kind="err")
        try:
            clean_key = validate_ssh_public_key(public_key)
        except ValidationError as exc:
            return _redirect("/admin/users", str(exc), flash_kind="err")
        db.add_ssh_key(user_id, label, clean_key)
        sys_mgr.sync_ssh_keys(target, db.list_ssh_keys_for_user(user_id))
        return _redirect("/admin/users", f"Added SSH key for '{target['username']}'.")

    @app.post("/admin/users/{user_id}/ssh-keys/{key_id}/delete")
    def admin_delete_user_ssh_key(
        request: Request,
        user_id: int,
        key_id: int,
        csrf_token: str = Form(""),
    ):
        _, nonce = _require_admin_user(request)
        _verify_csrf(nonce, csrf_token)
        target = db.get_user_by_id(user_id)
        if not target:
            return _redirect("/admin/users", "User not found.", flash_kind="err")
        if db.delete_ssh_key(key_id, user_id=user_id):
            sys_mgr.sync_ssh_keys(target, db.list_ssh_keys_for_user(user_id))
            return _redirect("/admin/users", f"Removed SSH key for '{target['username']}'.")
        return _redirect("/admin/users", "SSH key not found.", flash_kind="err")

    @app.post("/admin/users/{user_id}/delete")
    def admin_delete_user(
        request: Request,
        user_id: int,
        csrf_token: str = Form(""),
        remove_home: str | None = Form(None),
    ):
        admin, nonce = _require_admin_user(request)
        _verify_csrf(nonce, csrf_token)
        target = db.get_user_by_id(user_id)
        if not target:
            return _redirect("/admin/users", "User not found.", flash_kind="err")
        if int(target["id"]) == int(admin["id"]):
            return _redirect("/admin/users", "Cannot delete the currently signed-in admin.", flash_kind="err")
        if target["role"] == "admin" and db.count_admins() <= 1:
            return _redirect("/admin/users", "Cannot delete the last admin account.", flash_kind="err")

        user_sites = db.list_sites(user_id=user_id)
        for s in user_sites:
            sys_mgr.remove_site_runtime(db, s)
        db.delete_user(user_id)
        sys_mgr.write_caddyfile(db)
        sys_mgr.reload_caddy()
        sys_mgr.delete_linux_user(target["username"], remove_home=remove_home is not None)
        return _redirect("/admin/users", f"Deleted user '{target['username']}' and {len(user_sites)} site(s).")

    # ---- Admin: Sites & Ports ----

    @app.get("/admin/sites", response_class=HTMLResponse)
    def admin_sites_page(request: Request):
        _require_admin_user(request)
        sites = _enrich_sites(db.list_sites())
        users = db.list_users()
        available_ports = db.available_ports()
        suggested_port = available_ports[0] if available_ports else None
        opnsense_cfg = opnsense_mgr.get_config()
        return _render(
            request,
            "admin_sites.html",
            {
                "sites": sites,
                "users": users,
                "available_ports": available_ports,
                "suggested_port": suggested_port,
                "opnsense_cfg": opnsense_cfg,
            },
        )

    @app.post("/admin/sites/create")
    def admin_create_site(
        request: Request,
        csrf_token: str = Form(""),
        user_id: int = Form(...),
        name: str = Form(...),
        port: str = Form(""),
        mode: str = Form("static"),
        start_command: str = Form(""),
        static_dir: str = Form("public"),
        work_dir: str = Form("."),
        spa_fallback: str | None = Form(None),
        domain: str = Form(""),
    ):
        _, nonce = _require_admin_user(request)
        _verify_csrf(nonce, csrf_token)
        owner = db.get_user_by_id(user_id)
        if not owner:
            return _redirect("/admin/sites", "Selected user does not exist.", flash_kind="err")
        try:
            clean_domain = _validate_optional_initial_domain(domain)
            site = _create_site_for_owner(
                owner_id=user_id,
                name=name,
                port_raw=port,
                mode=mode,
                start_command=start_command,
                static_dir=static_dir,
                work_dir=work_dir,
                spa_fallback=spa_fallback is not None,
                auto_start=True,
            )
            if clean_domain:
                _queue_site_domain(int(site["id"]), clean_domain)
        except (ValidationError, ValueError, RuntimeError) as exc:
            return _redirect("/admin/sites", str(exc), flash_kind="err")
        msg = f"Created site '{site['name']}' for '{owner['username']}' on port {site['port']}."
        if clean_domain:
            msg += f" Provisioning '{clean_domain}' via OPNsense."
        return _redirect("/admin/sites", msg)

    @app.post("/admin/sites/{site_id}/port")
    def admin_update_site_port(
        request: Request,
        site_id: int,
        csrf_token: str = Form(""),
        port: int = Form(...),
    ):
        _, nonce = _require_admin_user(request)
        _verify_csrf(nonce, csrf_token)
        site = db.get_site_by_id(site_id)
        if not site:
            return _redirect("/admin/sites", "Site not found.", flash_kind="err")
        try:
            new_port = validate_port(port, cfg)
            updated = db.update_site_port(site_id, new_port)
            sys_mgr.apply_site_change(db, updated, prev_mode=updated["mode"], restart_if_running=True)
        except (ValidationError, ValueError, RuntimeError) as exc:
            return _redirect("/admin/sites", str(exc), flash_kind="err")
        sync_errors = opnsense_mgr.sync_site_port_change(site_id, new_port)
        if sync_errors:
            return _redirect(
                "/admin/sites",
                f"Reassigned '{site['name']}' to port {new_port}, but OPNsense HAProxy sync failed: {'; '.join(sync_errors)}",
                flash_kind="err",
            )
        return _redirect("/admin/sites", f"Reassigned '{site['name']}' to port {new_port}.")

    @app.post("/admin/sites/{site_id}/delete")
    def admin_delete_site(request: Request, site_id: int, csrf_token: str = Form("")):
        _, nonce = _require_admin_user(request)
        _verify_csrf(nonce, csrf_token)
        site = db.get_site_by_id(site_id)
        if not site:
            return _redirect("/admin/sites", "Site not found.", flash_kind="err")
        _delete_site_and_cleanup(site)
        return _redirect("/admin/sites", f"Removed site '{site['name']}' (port {site['port']}). User files on disk were preserved.")

    # ---- Admin: OPNsense Reverse Proxy Guide & Auto-Provisioning ----

    @app.get("/admin/proxy-guide", response_class=HTMLResponse)
    def admin_proxy_guide(request: Request):
        _require_admin_user(request)
        sites = _enrich_sites(db.list_sites())
        return _render(
            request,
            "admin_proxy_guide.html",
            {
                "sites": sites,
                "opnsense_cfg": opnsense_mgr.get_config(),
                "discovery": None,
            },
        )

    @app.post("/admin/opnsense/test", response_class=HTMLResponse)
    def admin_opnsense_test(request: Request, csrf_token: str = Form("")):
        _, nonce = _require_admin_user(request)
        _verify_csrf(nonce, csrf_token)
        sites = _enrich_sites(db.list_sites())
        discovery = opnsense_mgr.test_and_discover()
        return _render(
            request,
            "admin_proxy_guide.html",
            {
                "sites": sites,
                "opnsense_cfg": opnsense_mgr.get_config(),
                "discovery": discovery,
            },
        )

    @app.post("/admin/opnsense/settings")
    def admin_opnsense_save_settings(
        request: Request,
        csrf_token: str = Form(""),
        backend_host: str = Form(""),
        haproxy_frontend_uuid: str = Form(""),
        acme_account_uuid: str = Form(""),
        acme_validation_uuid: str = Form(""),
        acme_automation_uuid: str = Form(""),
        blocked_domains: str = Form(""),
    ):
        _, nonce = _require_admin_user(request)
        _verify_csrf(nonce, csrf_token)
        db.set_app_settings(
            {
                KEY_BACKEND_HOST: backend_host.strip(),
                KEY_FRONTEND_UUID: haproxy_frontend_uuid.strip(),
                KEY_ACME_ACCOUNT_UUID: acme_account_uuid.strip(),
                KEY_ACME_VALIDATION_UUID: acme_validation_uuid.strip(),
                KEY_ACME_AUTOMATION_UUID: acme_automation_uuid.strip(),
                KEY_BLOCKED_DOMAINS: blocked_domains.strip(),
            }
        )
        return _redirect("/admin/proxy-guide", "Saved OPNsense ACME & HAProxy integration settings.")

    # ---- Bearer JSON API v1 (for `site` CLI) ----

    @app.get("/api/v1/ports")
    def api_list_ports(user: dict = Depends(_require_bearer_user)):
        avail = db.available_ports()
        total = cfg.port_range_end - cfg.port_range_start + 1
        return {
            "port_range_start": cfg.port_range_start,
            "port_range_end": cfg.port_range_end,
            "available_ports": avail,
            "available_count": len(avail),
            "total_count": total,
        }

    @app.get("/api/v1/sites")
    def api_list_sites(user: dict = Depends(_require_bearer_user)):
        sites = _enrich_sites(db.list_sites(user_id=int(user["id"])))
        return {"username": user["username"], "sites": sites}

    @app.post("/api/v1/sites", status_code=status.HTTP_201_CREATED)
    def api_create_site(payload: SiteCreatePayload, user: dict = Depends(_require_bearer_user)):
        try:
            site = _create_site_for_owner(
                owner_id=int(user["id"]),
                name=payload.name,
                port_raw=payload.port,
                mode=payload.mode,
                start_command=payload.start_command,
                static_dir=payload.static_dir,
                work_dir=payload.work_dir,
                spa_fallback=payload.spa_fallback,
                auto_start=payload.auto_start,
            )
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc
        site["status"] = sys_mgr.site_status(site)
        return site

    @app.get("/api/v1/sites/{name}")
    def api_get_site(name: str, user: dict = Depends(_require_bearer_user)):
        site = db.get_site_by_user_and_name(int(user["id"]), name.strip().lower())
        if not site:
            raise HTTPException(status_code=404, detail=f"Site '{name}' not found.")
        site["status"] = sys_mgr.site_status(site)
        return site

    @app.delete("/api/v1/sites/{name}")
    def api_delete_site(name: str, user: dict = Depends(_require_bearer_user)):
        site = db.get_site_by_user_and_name(int(user["id"]), name.strip().lower())
        if not site:
            raise HTTPException(status_code=404, detail=f"Site '{name}' not found.")
        _delete_site_and_cleanup(site)
        return {"deleted": True, "site": site["name"], "port": site["port"]}

    @app.get("/api/v1/sites/{name}/domains")
    def api_list_site_domains(name: str, user: dict = Depends(_require_bearer_user)):
        site = db.get_site_by_user_and_name(int(user["id"]), name.strip().lower())
        if not site:
            raise HTTPException(status_code=404, detail=f"Site '{name}' not found.")
        return {"site": site["name"], "domains": db.list_domains_for_site(int(site["id"]))}

    @app.post("/api/v1/sites/{name}/domains", status_code=status.HTTP_201_CREATED)
    def api_add_site_domain(
        name: str,
        payload: DomainCreatePayload,
        user: dict = Depends(_require_bearer_user),
    ):
        site = db.get_site_by_user_and_name(int(user["id"]), name.strip().lower())
        if not site:
            raise HTTPException(status_code=404, detail=f"Site '{name}' not found.")
        opnsense_cfg = opnsense_mgr.get_config()
        if not opnsense_cfg.ready_for_routing:
            raise HTTPException(
                status_code=400,
                detail="OPNsense automatic domain provisioning is not configured on this server.",
            )
        try:
            clean_domain = validate_domain(payload.domain, opnsense_cfg.blocked_domain_set)
            rec = db.create_site_domain(int(site["id"]), clean_domain)
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if payload.wait:
            return opnsense_mgr.provision_domain_sync(int(rec["id"]))
        db.update_site_domain(
            int(rec["id"]),
            status="provisioning",
            status_detail="Queued OPNsense certificate & HAProxy configuration...",
        )
        opnsense_mgr.provision_domain_async(int(rec["id"]))
        return db.get_domain_by_id(int(rec["id"]))

    @app.post("/api/v1/sites/{name}/domains/{domain}/verify")
    def api_verify_site_domain(name: str, domain: str, user: dict = Depends(_require_bearer_user)):
        site = db.get_site_by_user_and_name(int(user["id"]), name.strip().lower())
        if not site:
            raise HTTPException(status_code=404, detail=f"Site '{name}' not found.")
        rec = db.get_domain_by_name(domain)
        if not rec or int(rec["site_id"]) != int(site["id"]):
            raise HTTPException(status_code=404, detail=f"Domain '{domain}' not found on site '{name}'.")
        return opnsense_mgr.verify_domain(int(rec["id"]))

    @app.delete("/api/v1/sites/{name}/domains/{domain}")
    def api_delete_site_domain(name: str, domain: str, user: dict = Depends(_require_bearer_user)):
        site = db.get_site_by_user_and_name(int(user["id"]), name.strip().lower())
        if not site:
            raise HTTPException(status_code=404, detail=f"Site '{name}' not found.")
        rec = db.get_domain_by_name(domain)
        if not rec or int(rec["site_id"]) != int(site["id"]):
            raise HTTPException(status_code=404, detail=f"Domain '{domain}' not found on site '{name}'.")
        try:
            opnsense_mgr.remove_domain(int(rec["id"]))
        except OpnsenseError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc
        return {"deleted": True, "site": site["name"], "domain": rec["domain"]}

    @app.post("/api/v1/sites/{name}/{action}")
    def api_site_action(name: str, action: str, user: dict = Depends(_require_bearer_user)):
        site = db.get_site_by_user_and_name(int(user["id"]), name.strip().lower())
        if not site:
            raise HTTPException(status_code=404, detail=f"Site '{name}' not found.")
        try:
            st = sys_mgr.control_site(site, action.strip().lower())
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"site": site["name"], "action": action, "status": st}

    @app.patch("/api/v1/sites/{name}/config")
    def api_patch_site_config(
        name: str,
        payload: SiteConfigPatch,
        user: dict = Depends(_require_bearer_user),
    ):
        site = db.get_site_by_user_and_name(int(user["id"]), name.strip().lower())
        if not site:
            raise HTTPException(status_code=404, detail=f"Site '{name}' not found.")
        prev_port = int(site["port"])
        try:
            new_port = validate_port(payload.port, cfg) if payload.port is not None else None
            new_mode = (payload.mode if payload.mode is not None else site["mode"]).strip().lower()
            if new_mode not in {"static", "app"}:
                raise ValidationError("Mode must be 'static' or 'app'.")
            raw_cmd = payload.start_command if payload.start_command is not None else site["start_command"]
            new_cmd = validate_start_command(raw_cmd, new_mode)
            new_static = validate_rel_subpath(
                payload.static_dir if payload.static_dir is not None else site["static_dir"],
                "static_dir",
                default="public",
            )
            new_work = validate_rel_subpath(
                payload.work_dir if payload.work_dir is not None else site["work_dir"],
                "work_dir",
                default=".",
            )
            new_spa = payload.spa_fallback if payload.spa_fallback is not None else bool(site["spa_fallback"])
            new_auto = payload.auto_start if payload.auto_start is not None else bool(site["auto_start"])

            prev_mode = site["mode"]
            updated = db.update_site_config(
                site_id=int(site["id"]),
                mode=new_mode,
                start_command=new_cmd,
                static_dir=new_static,
                work_dir=new_work,
                spa_fallback=new_spa,
                auto_start=new_auto,
                port=new_port,
            )
            sys_mgr.apply_site_change(db, updated, prev_mode=prev_mode, restart_if_running=True)
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

        if int(updated["port"]) != prev_port:
            sync_errors = opnsense_mgr.sync_site_port_change(int(site["id"]), int(updated["port"]))
            if sync_errors:
                updated["opnsense_sync_errors"] = sync_errors
        updated["status"] = sys_mgr.site_status(updated)
        return updated

    @app.get("/api/v1/sites/{name}/logs")
    def api_site_logs(
        name: str,
        stream: str = "both",
        lines: int = 100,
        user: dict = Depends(_require_bearer_user),
    ):
        site = db.get_site_by_user_and_name(int(user["id"]), name.strip().lower())
        if not site:
            raise HTTPException(status_code=404, detail=f"Site '{name}' not found.")
        return sys_mgr.read_site_logs(site, stream=stream, lines=lines)

    @app.get("/api/v1/sites/{name}/env")
    def api_get_env(name: str, user: dict = Depends(_require_bearer_user)):
        site = db.get_site_by_user_and_name(int(user["id"]), name.strip().lower())
        if not site:
            raise HTTPException(status_code=404, detail=f"Site '{name}' not found.")
        return {"site": site["name"], "port": site["port"], "env": site.get("env") or {}}

    @app.put("/api/v1/sites/{name}/env/{key}")
    def api_put_env(name: str, key: str, payload: EnvValuePut, user: dict = Depends(_require_bearer_user)):
        site = db.get_site_by_user_and_name(int(user["id"]), name.strip().lower())
        if not site:
            raise HTTPException(status_code=404, detail=f"Site '{name}' not found.")
        try:
            clean_key = validate_env_key(key)
            clean_val = validate_env_value(payload.value)
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        env_dict = dict(site.get("env") or {})
        env_dict[clean_key] = clean_val
        updated = db.set_site_env(int(site["id"]), env_dict)
        sys_mgr.write_site_env_file(user, updated)
        return {"site": site["name"], "env": updated["env"]}

    @app.delete("/api/v1/sites/{name}/env/{key}")
    def api_delete_env(name: str, key: str, user: dict = Depends(_require_bearer_user)):
        site = db.get_site_by_user_and_name(int(user["id"]), name.strip().lower())
        if not site:
            raise HTTPException(status_code=404, detail=f"Site '{name}' not found.")
        env_dict = dict(site.get("env") or {})
        existed = key in env_dict
        env_dict.pop(key, None)
        updated = db.set_site_env(int(site["id"]), env_dict)
        sys_mgr.write_site_env_file(user, updated)
        return {"site": site["name"], "deleted": existed, "env": updated["env"]}

    return app

