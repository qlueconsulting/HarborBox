"""OPNsense ACME Client (HTTP-01 / wildcard reuse) and HAProxy automation for HarborBox."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import logging
import re
import socket
import ssl
import threading
import time
from typing import Any
from urllib.parse import urlparse

from cryptography import x509
from cryptography.x509.oid import NameOID
import httpx

from .config import Settings
from .db import Database, utc_now_iso
from .security import RESERVED_DOMAINS

log = logging.getLogger("harborbox.opnsense")

# App settings keys stored in SQLite (non-secret only; API key/secret stay in env vars)
KEY_BACKEND_HOST = "opnsense_backend_host"
KEY_FRONTEND_UUID = "opnsense_haproxy_frontend_uuid"
KEY_ACME_ACCOUNT_UUID = "opnsense_acme_account_uuid"
KEY_ACME_VALIDATION_UUID = "opnsense_acme_validation_uuid"
KEY_ACME_AUTOMATION_UUID = "opnsense_acme_automation_uuid"
KEY_BLOCKED_DOMAINS = "opnsense_blocked_domains"

_SANITIZE_RE = re.compile(r"[^a-z0-9_]+")
_CONFIGTEST_ERR_RE = re.compile(r"\b(ALERT|FATAL|ERROR|INVALID|EMERGENCY)\b|cannot find|unknown|failed", re.IGNORECASE)


class OpnsenseError(RuntimeError):
    """Raised when an OPNsense API call or verification step fails."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass
class OpnsenseRuntimeConfig:
    url: str = ""
    api_key: str = ""
    api_secret: str = ""
    verify_ssl: bool = False
    ca_bundle: str = ""
    backend_host: str = ""
    haproxy_frontend_uuid: str = ""
    acme_account_uuid: str = ""
    acme_validation_uuid: str = ""
    acme_automation_uuid: str = ""
    blocked_domains_raw: str = ""
    public_host: str = ""
    verify_timeout: int = 10
    acme_poll_timeout: int = 90

    @property
    def credentials_configured(self) -> bool:
        return bool(self.url and self.api_key and self.api_secret)

    @property
    def ready_for_routing(self) -> bool:
        return bool(self.credentials_configured and self.backend_host and self.haproxy_frontend_uuid)

    @property
    def ready_for_acme(self) -> bool:
        return bool(self.credentials_configured and self.acme_account_uuid and self.acme_validation_uuid)

    @property
    def opnsense_host(self) -> str:
        if not self.url:
            return ""
        parsed = urlparse(self.url if "://" in self.url else f"https://{self.url}")
        return (parsed.hostname or "").strip().lower()

    @property
    def blocked_domain_set(self) -> set[str]:
        blocked: set[str] = set(RESERVED_DOMAINS)
        if self.opnsense_host and "." in self.opnsense_host:
            blocked.add(self.opnsense_host)
        pub = (self.public_host or "").strip().lower().rstrip(".")
        if pub and "." in pub:
            blocked.add(pub)
        for token in (self.blocked_domains_raw or "").replace("\n", ",").split(","):
            cleaned = token.strip().lower().rstrip(".")
            if cleaned:
                blocked.add(cleaned)
        return blocked


def resolve_opnsense_config(settings: Settings, db: Database) -> OpnsenseRuntimeConfig:
    stored = db.get_app_settings()
    backend_host = (
        stored.get(KEY_BACKEND_HOST, "").strip()
        or settings.opnsense_backend_host
        or settings.public_host
    )
    return OpnsenseRuntimeConfig(
        url=(settings.opnsense_url or "").strip().rstrip("/"),
        api_key=settings.opnsense_api_key,
        api_secret=settings.opnsense_api_secret,
        verify_ssl=settings.opnsense_verify_ssl,
        ca_bundle=settings.opnsense_ca_bundle,
        backend_host=backend_host,
        haproxy_frontend_uuid=stored.get(KEY_FRONTEND_UUID, "").strip() or settings.opnsense_haproxy_frontend_uuid,
        acme_account_uuid=stored.get(KEY_ACME_ACCOUNT_UUID, "").strip() or settings.opnsense_acme_account_uuid,
        acme_validation_uuid=stored.get(KEY_ACME_VALIDATION_UUID, "").strip() or settings.opnsense_acme_validation_uuid,
        acme_automation_uuid=stored.get(KEY_ACME_AUTOMATION_UUID, "").strip() or settings.opnsense_acme_automation_uuid,
        blocked_domains_raw=stored.get(KEY_BLOCKED_DOMAINS, "").strip() or settings.opnsense_blocked_domains,
        public_host=settings.public_host,
        verify_timeout=max(2, int(settings.opnsense_verify_timeout)),
        acme_poll_timeout=max(5, int(settings.opnsense_acme_poll_timeout)),
    )


def domain_matches_pattern(domain: str, pattern: str) -> bool:
    """Match an exact hostname or single-level RFC 6125 wildcard (e.g. *.example.com)."""
    d = (domain or "").strip().lower().rstrip(".")
    p = (pattern or "").strip().lower().rstrip(".")
    if not d or not p:
        return False
    if d == p:
        return True
    if p.startswith("*."):
        suffix = p[1:]  # ".example.com"
        if not d.endswith(suffix):
            return False
        prefix = d[: -len(suffix)]
        # Exactly one label before suffix (no dots)
        return bool(prefix) and "." not in prefix
    return False


def _extract_hostnames_from_label(label: str) -> list[str]:
    """Pull candidate exact/wildcard DNS names out of an OPNsense cert display label."""
    if not label:
        return []
    return re.findall(r"(?:\*\.)?[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+", label)


def _selected_keys(field: Any) -> list[str]:
    """Extract selected keys from an OPNsense MVC option map or CSV string."""
    if field is None:
        return []
    if isinstance(field, dict):
        selected: list[str] = []
        for key, meta in field.items():
            if not key:
                continue
            if isinstance(meta, dict):
                sel = meta.get("selected")
                if sel in (1, "1", True):
                    selected.append(str(key))
            elif meta in (1, "1", True):
                selected.append(str(key))
        return selected
    if isinstance(field, list):
        return [str(x).strip() for x in field if str(x).strip()]
    if isinstance(field, str):
        return [part.strip() for part in field.split(",") if part.strip()]
    return []


def _option_map(field: Any) -> dict[str, dict[str, Any]]:
    """Return {key: {'value': label, 'selected': bool}} for an OPNsense MVC option map."""
    result: dict[str, dict[str, Any]] = {}
    if not isinstance(field, dict):
        return result
    for key, meta in field.items():
        if not key:
            continue
        if isinstance(meta, dict):
            result[str(key)] = {
                "value": str(meta.get("value", "")),
                "selected": meta.get("selected") in (1, "1", True),
            }
    return result


def _safe_obj_name(prefix: str, domain: str) -> str:
    slug = _SANITIZE_RE.sub("_", domain.lower()).strip("_")[:36]
    digest = hashlib.sha256(domain.lower().encode("utf-8")).hexdigest()[:6]
    return f"hb_{prefix}_{slug}_{digest}"


def _format_validations(validations: Any) -> str:
    if isinstance(validations, dict):
        parts = [f"{k}: {v}" for k, v in validations.items()]
        return "; ".join(parts)
    if isinstance(validations, list):
        return "; ".join(str(x) for x in validations)
    return str(validations or "").strip()


class OpnsenseClient:
    """Thin HTTP client for OPNsense os-haproxy and os-acme-client REST APIs."""

    def __init__(
        self,
        config: OpnsenseRuntimeConfig,
        transport: httpx.BaseTransport | None = None,
        lock: threading.Lock | None = None,
    ) -> None:
        self.config = config
        self._transport = transport
        self._lock = lock or threading.Lock()

    def _verify_param(self) -> bool | str:
        if self.config.ca_bundle:
            return self.config.ca_bundle
        return bool(self.config.verify_ssl)

    def _client(self) -> httpx.Client:
        if not self.config.credentials_configured:
            raise OpnsenseError(
                "OPNsense API credentials are not configured. Set OPNSENSE_URL, OPNSENSE_API_KEY, and OPNSENSE_API_SECRET in .env."
            )
        return httpx.Client(
            base_url=self.config.url,
            auth=(self.config.api_key, self.config.api_secret),
            verify=self._verify_param(),
            timeout=30.0,
            transport=self._transport,
        )

    def _request(self, method: str, path: str, json_body: dict | None = None) -> dict[str, Any]:
        api_path = path if path.startswith("/api/") else f"/api/{path.lstrip('/')}"
        try:
            with self._client() as client:
                resp = client.request(method, api_path, json=json_body)
        except httpx.HTTPError as exc:
            raise OpnsenseError(f"Could not connect to OPNsense at {self.config.url}: {exc}") from exc

        if resp.status_code == 401:
            raise OpnsenseError(
                "OPNsense authentication failed (HTTP 401). Verify OPNSENSE_API_KEY and OPNSENSE_API_SECRET.",
                status_code=401,
            )
        if resp.status_code == 403:
            raise OpnsenseError(
                f"OPNsense permission denied (HTTP 403) on {api_path}. Ensure the harborbox-api group has 'Services: HAProxy' and 'Services: ACME Client' privileges.",
                status_code=403,
            )
        if resp.status_code >= 400:
            detail = (resp.text or "").strip()[:300]
            raise OpnsenseError(
                f"OPNsense API error (HTTP {resp.status_code}) on {api_path}: {detail}",
                status_code=resp.status_code,
            )

        try:
            data = resp.json()
        except ValueError as exc:
            raise OpnsenseError(f"Unexpected non-JSON response from OPNsense on {api_path}.") from exc

        if isinstance(data, dict) and data.get("result") == "failed":
            vmsg = _format_validations(data.get("validations"))
            msg = vmsg or str(data.get("message") or "validation failed")
            raise OpnsenseError(f"OPNsense rejected {api_path}: {msg}")

        return data if isinstance(data, dict) else {"raw": data}

    # ---- Discovery & Connection Test ----

    def _search_rows(self, path: str) -> list[dict[str, Any]]:
        data = self._request("POST", path, json_body={"current": 1, "rowCount": 500, "searchPhrase": ""})
        rows = data.get("rows")
        return rows if isinstance(rows, list) else []

    def test_and_discover(self) -> dict[str, Any]:
        report: dict[str, Any] = {
            "ok": False,
            "haproxy_ok": False,
            "acme_ok": False,
            "errors": [],
            "frontends": [],
            "acme_accounts": [],
            "acme_validations": [],
            "acme_automations": [],
            "acme_cert_count": 0,
        }
        try:
            frontends = self._search_rows("/api/haproxy/settings/search_frontends")
            report["haproxy_ok"] = True
            report["frontends"] = [
                {
                    "uuid": str(r.get("uuid", "")),
                    "name": str(r.get("name", r.get("description", ""))),
                    "bind": str(r.get("bind", "")),
                    "ssl_enabled": str(r.get("ssl_enabled", "0")) == "1",
                }
                for r in frontends
                if r.get("uuid")
            ]
        except OpnsenseError as exc:
            report["errors"].append(f"HAProxy: {exc}")

        try:
            accounts = self._search_rows("/api/acmeclient/accounts/search")
            validations = self._search_rows("/api/acmeclient/validations/search")
            actions = self._search_rows("/api/acmeclient/actions/search")
            certs = self._search_rows("/api/acmeclient/certificates/search")
            report["acme_ok"] = True
            report["acme_accounts"] = [
                {"uuid": str(r.get("uuid", "")), "name": str(r.get("name", r.get("description", "")))}
                for r in accounts
                if r.get("uuid")
            ]
            report["acme_validations"] = [
                {
                    "uuid": str(r.get("uuid", "")),
                    "name": str(r.get("name", r.get("description", ""))),
                    "method": str(r.get("method", "")),
                }
                for r in validations
                if r.get("uuid")
            ]
            report["acme_automations"] = [
                {"uuid": str(r.get("uuid", "")), "name": str(r.get("name", r.get("description", "")))}
                for r in actions
                if r.get("uuid")
            ]
            report["acme_cert_count"] = len(certs)
        except OpnsenseError as exc:
            report["errors"].append(f"ACME Client: {exc}")

        report["ok"] = report["haproxy_ok"] and report["acme_ok"]
        return report

    # ---- Certificates (Wildcard Reuse + HTTP-01 Issuance) ----

    def find_matching_certificate(self, domain: str, frontend_uuid: str) -> dict[str, str] | None:
        """Return {'cert_ref_id', 'acme_cert_uuid', 'cert_mode', 'label'} if an existing cert matches."""
        # 1. Check HAProxy frontend's already-attached certs (covers manual/imported wildcard certs too)
        if frontend_uuid:
            fe_data = self._request("GET", f"/api/haproxy/settings/get_frontend/{frontend_uuid}")
            fe = fe_data.get("frontend") or {}
            for field_name in ("ssl_certificates", "ssl_default_certificate"):
                opt_map = _option_map(fe.get(field_name))
                for ref_id, meta in opt_map.items():
                    if not meta.get("selected"):
                        continue
                    label = meta.get("value", "")
                    for candidate in _extract_hostnames_from_label(label):
                        if domain_matches_pattern(domain, candidate):
                            return {
                                "cert_ref_id": ref_id,
                                "acme_cert_uuid": "",
                                "cert_mode": "wildcard" if candidate.startswith("*.") else "acme",
                                "label": label,
                            }

        # 2. Check ACME Client certificates that are already enabled & issued (statusCode == 200)
        try:
            certs = self._search_rows("/api/acmeclient/certificates/search")
        except OpnsenseError:
            return None

        for row in certs:
            if str(row.get("enabled", "1")) == "0":
                continue
            if str(row.get("statusCode", "")) != "200":
                continue
            cert_ref_id = str(row.get("certRefId", "")).strip()
            if not cert_ref_id:
                continue
            patterns = [str(row.get("name", "")).strip()]
            raw_alt = str(row.get("altNames", "") or "")
            patterns.extend(p.strip() for p in raw_alt.split(",") if p.strip())
            if any(domain_matches_pattern(domain, p) for p in patterns):
                is_wildcard = any(p.startswith("*.") for p in patterns if domain_matches_pattern(domain, p))
                return {
                    "cert_ref_id": cert_ref_id,
                    "acme_cert_uuid": "",
                    "cert_mode": "wildcard" if is_wildcard else "acme",
                    "label": str(row.get("name", "")),
                }
        return None

    def ensure_acme_certificate(
        self,
        domain: str,
        account_uuid: str,
        validation_uuid: str,
        automation_uuid: str = "",
        poll_timeout: int = 90,
        poll_interval: float = 2.0,
    ) -> dict[str, str]:
        """Create (if missing) and sign a per-domain ACME HTTP-01 certificate in OPNsense."""
        if not account_uuid or not validation_uuid:
            raise OpnsenseError(
                "No existing wildcard certificate matched this domain, and ACME Account / HTTP-01 Validation Method are not configured in Admin -> OPNsense Guide."
            )

        existing_uuid = ""
        certs = self._search_rows("/api/acmeclient/certificates/search")
        for row in certs:
            if str(row.get("name", "")).strip().lower() == domain.lower():
                existing_uuid = str(row.get("uuid", "")).strip()
                if str(row.get("statusCode", "")) == "200" and str(row.get("certRefId", "")).strip():
                    return {
                        "acme_cert_uuid": existing_uuid,
                        "cert_ref_id": str(row["certRefId"]).strip(),
                        "cert_mode": "acme",
                    }
                break

        if not existing_uuid:
            payload = {
                "certificate": {
                    "enabled": "1",
                    "name": domain,
                    "description": f"Managed by HarborBox ({domain})",
                    "altNames": "",
                    "account": account_uuid,
                    "validationMethod": validation_uuid,
                    "keyLength": "key_ec256",
                    "autoRenewal": "1",
                    "restartActions": automation_uuid,
                }
            }
            add_res = self._request("POST", "/api/acmeclient/certificates/add", json_body=payload)
            existing_uuid = str(add_res.get("uuid", "")).strip()
            if not existing_uuid:
                raise OpnsenseError(f"OPNsense ACME did not return a UUID when adding certificate for '{domain}'.")

        self._request("POST", f"/api/acmeclient/certificates/sign/{existing_uuid}", json_body={})

        deadline = time.monotonic() + max(1, poll_timeout)
        last_status = ""
        while True:
            cert_data = self._request("GET", f"/api/acmeclient/certificates/get/{existing_uuid}")
            cert = cert_data.get("certificate") or {}
            status_code = str(cert.get("statusCode", "")).strip()
            cert_ref_id = str(cert.get("certRefId", "")).strip()
            last_status = status_code

            if status_code == "200" and cert_ref_id:
                return {
                    "acme_cert_uuid": existing_uuid,
                    "cert_ref_id": cert_ref_id,
                    "cert_mode": "acme",
                }
            if status_code in {"300", "400", "500"}:
                raise OpnsenseError(
                    f"ACME certificate issuance failed for '{domain}' (statusCode={status_code}). "
                    "Verify DNS points to your public IP, port 80 forwards to OPNsense HTTP-01 validation, and check OPNsense ACME logs."
                )
            if time.monotonic() >= deadline:
                raise OpnsenseError(
                    f"Timed out waiting for ACME certificate issuance for '{domain}' (last statusCode={last_status or 'pending'}). "
                    "Check OPNsense -> Services -> ACME Client -> Log Files."
                )
            time.sleep(poll_interval)

    # ---- HAProxy Routing ----

    def _configtest_and_reconfigure(self) -> None:
        test_res = self._request("GET", "/api/haproxy/service/configtest")
        result_text = str(test_res.get("result", "")).strip()
        if result_text and _CONFIGTEST_ERR_RE.search(result_text):
            raise OpnsenseError(f"HAProxy configtest failed: {result_text}")
        self._request("POST", "/api/haproxy/service/reconfigure", json_body={})

    def provision_haproxy_route(
        self,
        domain: str,
        backend_host: str,
        backend_port: int,
        frontend_uuid: str,
        cert_ref_id: str = "",
        existing: dict[str, str] | None = None,
    ) -> dict[str, str]:
        """Create/update HAProxy server, backend, ACL, action, attach to frontend, test & reload."""
        existing = existing or {}
        server_uuid = existing.get("haproxy_server_uuid", "")
        backend_uuid = existing.get("haproxy_backend_uuid", "")
        acl_uuid = existing.get("haproxy_acl_uuid", "")
        action_uuid = existing.get("haproxy_action_uuid", "")

        server_payload = {
            "server": {
                "enabled": "1",
                "name": _safe_obj_name("srv", domain),
                "description": f"HarborBox {domain}",
                "type": "static",
                "address": backend_host,
                "port": str(int(backend_port)),
                "ssl": "0",
                "sslVerify": "0",
            }
        }
        if server_uuid:
            self._request("POST", f"/api/haproxy/settings/set_server/{server_uuid}", json_body=server_payload)
        else:
            res = self._request("POST", "/api/haproxy/settings/add_server", json_body=server_payload)
            server_uuid = str(res.get("uuid", "")).strip()
            if not server_uuid:
                raise OpnsenseError("OPNsense HAProxy did not return a server UUID.")

        if not backend_uuid:
            backend_payload = {
                "backend": {
                    "enabled": "1",
                    "name": _safe_obj_name("be", domain),
                    "description": f"HarborBox backend for {domain}",
                    "mode": "http",
                    "algorithm": "roundrobin",
                    "linkedServers": server_uuid,
                }
            }
            res = self._request("POST", "/api/haproxy/settings/add_backend", json_body=backend_payload)
            backend_uuid = str(res.get("uuid", "")).strip()
            if not backend_uuid:
                raise OpnsenseError("OPNsense HAProxy did not return a backend UUID.")

        if not acl_uuid:
            acl_payload = {
                "acl": {
                    "name": _safe_obj_name("acl", domain),
                    "description": f"HarborBox host match {domain}",
                    "expression": "hdr",
                    "negate": "0",
                    "caseSensitive": "0",
                    "hdr": domain,
                }
            }
            res = self._request("POST", "/api/haproxy/settings/add_acl", json_body=acl_payload)
            acl_uuid = str(res.get("uuid", "")).strip()
            if not acl_uuid:
                raise OpnsenseError("OPNsense HAProxy did not return an ACL UUID.")

        if not action_uuid:
            action_payload = {
                "action": {
                    "enabled": "1",
                    "name": _safe_obj_name("rule", domain),
                    "description": f"HarborBox route {domain}",
                    "testType": "if",
                    "linkedAcls": acl_uuid,
                    "operator": "and",
                    "type": "use_backend",
                    "use_backend": backend_uuid,
                }
            }
            res = self._request("POST", "/api/haproxy/settings/add_action", json_body=action_payload)
            action_uuid = str(res.get("uuid", "")).strip()
            if not action_uuid:
                raise OpnsenseError("OPNsense HAProxy did not return an action/rule UUID.")

        with self._lock:
            fe_data = self._request("GET", f"/api/haproxy/settings/get_frontend/{frontend_uuid}")
            fe = fe_data.get("frontend") or {}
            prev_actions = _selected_keys(fe.get("linkedActions"))
            prev_certs = _selected_keys(fe.get("ssl_certificates"))

            new_actions = list(prev_actions)
            if action_uuid not in new_actions:
                new_actions.append(action_uuid)

            new_certs = list(prev_certs)
            if cert_ref_id and cert_ref_id not in new_certs:
                new_certs.append(cert_ref_id)

            patch_fe: dict[str, str] = {"linkedActions": ",".join(new_actions)}
            if cert_ref_id:
                patch_fe["ssl_certificates"] = ",".join(new_certs)

            self._request(
                "POST",
                f"/api/haproxy/settings/set_frontend/{frontend_uuid}",
                json_body={"frontend": patch_fe},
            )

            try:
                self._configtest_and_reconfigure()
            except OpnsenseError:
                # Roll back frontend linkage so an invalid HarborBox rule does not break OPNsense
                rollback_fe: dict[str, str] = {"linkedActions": ",".join(prev_actions)}
                if cert_ref_id:
                    rollback_fe["ssl_certificates"] = ",".join(prev_certs)
                try:
                    self._request(
                        "POST",
                        f"/api/haproxy/settings/set_frontend/{frontend_uuid}",
                        json_body={"frontend": rollback_fe},
                    )
                except OpnsenseError as rb_exc:
                    log.error("Failed rolling back HAProxy frontend %s: %s", frontend_uuid, rb_exc)
                raise

        return {
            "haproxy_server_uuid": server_uuid,
            "haproxy_backend_uuid": backend_uuid,
            "haproxy_acl_uuid": acl_uuid,
            "haproxy_action_uuid": action_uuid,
        }

    def update_server_port(self, server_uuid: str, new_port: int) -> None:
        if not server_uuid:
            return
        with self._lock:
            self._request(
                "POST",
                f"/api/haproxy/settings/set_server/{server_uuid}",
                json_body={"server": {"port": str(int(new_port))}},
            )
            self._configtest_and_reconfigure()

    def deprovision_domain(self, domain_rec: dict, frontend_uuid: str, detach_cert: bool) -> None:
        action_uuid = str(domain_rec.get("haproxy_action_uuid", "")).strip()
        acl_uuid = str(domain_rec.get("haproxy_acl_uuid", "")).strip()
        backend_uuid = str(domain_rec.get("haproxy_backend_uuid", "")).strip()
        server_uuid = str(domain_rec.get("haproxy_server_uuid", "")).strip()
        cert_ref_id = str(domain_rec.get("cert_ref_id", "")).strip()
        acme_cert_uuid = str(domain_rec.get("acme_cert_uuid", "")).strip()
        cert_mode = str(domain_rec.get("cert_mode", "acme"))

        with self._lock:
            if frontend_uuid and (action_uuid or (detach_cert and cert_mode == "acme" and cert_ref_id)):
                fe_data = self._request("GET", f"/api/haproxy/settings/get_frontend/{frontend_uuid}")
                fe = fe_data.get("frontend") or {}
                patch_fe: dict[str, str] = {}
                if action_uuid:
                    actions = [a for a in _selected_keys(fe.get("linkedActions")) if a != action_uuid]
                    patch_fe["linkedActions"] = ",".join(actions)
                if detach_cert and cert_mode == "acme" and cert_ref_id:
                    certs = [c for c in _selected_keys(fe.get("ssl_certificates")) if c != cert_ref_id]
                    patch_fe["ssl_certificates"] = ",".join(certs)
                if patch_fe:
                    self._request(
                        "POST",
                        f"/api/haproxy/settings/set_frontend/{frontend_uuid}",
                        json_body={"frontend": patch_fe},
                    )

            for path, uid in (
                ("/api/haproxy/settings/del_action", action_uuid),
                ("/api/haproxy/settings/del_acl", acl_uuid),
                ("/api/haproxy/settings/del_backend", backend_uuid),
                ("/api/haproxy/settings/del_server", server_uuid),
            ):
                if uid:
                    self._request("POST", f"{path}/{uid}", json_body={})

            if any((action_uuid, acl_uuid, backend_uuid, server_uuid)):
                self._configtest_and_reconfigure()

        if detach_cert and cert_mode == "acme" and acme_cert_uuid:
            self._request("POST", f"/api/acmeclient/certificates/del/{acme_cert_uuid}", json_body={})


def _cert_matches_domain(cert: x509.Certificate, domain: str) -> bool:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns_names = san.get_values_for_type(x509.DNSName)
        if any(domain_matches_pattern(domain, name) for name in dns_names):
            return True
    except x509.ExtensionNotFound:
        pass

    cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    for attr in cn_attrs:
        if domain_matches_pattern(domain, str(attr.value)):
            return True
    return False


def verify_domain_live(domain: str, timeout: int = 10, fallback_host: str = "") -> dict[str, Any]:
    """Perform a live TLS handshake + HTTPS GET check against the domain."""
    target_host = domain
    used_fallback = False
    try:
        socket.getaddrinfo(domain, 443)
    except socket.gaierror:
        if fallback_host:
            target_host = fallback_host
            used_fallback = True
        else:
            return {
                "active": False,
                "http_status": None,
                "cert_not_after": "",
                "detail": f"DNS lookup failed for '{domain}'.",
            }

    cert_not_after = ""
    ssl_ctx = ssl.create_default_context()
    try:
        with socket.create_connection((target_host, 443), timeout=timeout) as sock:
            with ssl_ctx.wrap_socket(sock, server_hostname=domain) as tls_sock:
                der_cert = tls_sock.getpeercert(binary_form=True)
                if not der_cert:
                    return {
                        "active": False,
                        "http_status": None,
                        "cert_not_after": "",
                        "detail": "No TLS certificate presented by server.",
                    }
                cert = x509.load_der_x509_certificate(der_cert)
                if not _cert_matches_domain(cert, domain):
                    return {
                        "active": False,
                        "http_status": None,
                        "cert_not_after": "",
                        "detail": f"TLS certificate does not match '{domain}'.",
                    }
                not_after = cert.not_valid_after_utc
                cert_not_after = not_after.strftime("%Y-%m-%dT%H:%M:%SZ")
                if not_after <= datetime.now(timezone.utc):
                    return {
                        "active": False,
                        "http_status": None,
                        "cert_not_after": cert_not_after,
                        "detail": f"TLS certificate expired on {cert_not_after}.",
                    }
    except ssl.SSLCertVerificationError as exc:
        return {
            "active": False,
            "http_status": None,
            "cert_not_after": cert_not_after,
            "detail": f"TLS certificate verification failed: {exc.verify_message or exc}",
        }
    except (OSError, ssl.SSLError) as exc:
        return {
            "active": False,
            "http_status": None,
            "cert_not_after": cert_not_after,
            "detail": f"TLS connection failed ({target_host}:443): {exc}",
        }

    try:
        with httpx.Client(verify=True, timeout=timeout, follow_redirects=False) as client:
            if used_fallback:
                resp = client.get(
                    f"https://{target_host}/",
                    headers={"Host": domain},
                    extensions={"sni_hostname": domain},
                )
            else:
                resp = client.get(f"https://{domain}/")
            status_code = int(resp.status_code)
    except httpx.HTTPError as exc:
        return {
            "active": False,
            "http_status": None,
            "cert_not_after": cert_not_after,
            "detail": f"HTTPS request failed: {exc}",
        }

    if status_code in (502, 503, 504):
        return {
            "active": False,
            "http_status": status_code,
            "cert_not_after": cert_not_after,
            "detail": f"Reverse proxy returned HTTP {status_code} (check HarborBox site status and port).",
        }

    via_note = f" (via {target_host})" if used_fallback else ""
    return {
        "active": True,
        "http_status": status_code,
        "cert_not_after": cert_not_after,
        "detail": f"Verified HTTPS (HTTP {status_code}, valid TLS until {cert_not_after[:10]}){via_note}.",
    }


class OpnsenseManager:
    """High-level coordinator tying OPNsense API calls to HarborBox's SQLite state."""

    def __init__(
        self,
        settings: Settings,
        db: Database,
        client_factory=None,
        verifier=None,
    ) -> None:
        self.settings = settings
        self.db = db
        self._lock = threading.Lock()
        self._client_factory = client_factory or (lambda cfg: OpnsenseClient(cfg, lock=self._lock))
        self._verifier = verifier or verify_domain_live

    def get_config(self) -> OpnsenseRuntimeConfig:
        return resolve_opnsense_config(self.settings, self.db)

    def test_and_discover(self) -> dict[str, Any]:
        cfg = self.get_config()
        if not cfg.credentials_configured:
            return {
                "ok": False,
                "haproxy_ok": False,
                "acme_ok": False,
                "errors": ["Set OPNSENSE_URL, OPNSENSE_API_KEY, and OPNSENSE_API_SECRET in .env first."],
                "frontends": [],
                "acme_accounts": [],
                "acme_validations": [],
                "acme_automations": [],
                "acme_cert_count": 0,
            }
        client = self._client_factory(cfg)
        return client.test_and_discover()

    def provision_domain_sync(self, domain_id: int) -> dict:
        rec = self.db.get_domain_by_id(domain_id)
        if not rec:
            raise OpnsenseError("Domain record not found.")

        cfg = self.get_config()
        if not cfg.ready_for_routing:
            updated = self.db.update_site_domain(
                domain_id,
                status="error",
                status_detail="OPNsense integration is not fully configured (missing URL, credentials, Backend Host, or Frontend UUID).",
            )
            return updated

        self.db.update_site_domain(
            domain_id,
            status="provisioning",
            status_detail="Checking TLS certificates and configuring HAProxy...",
        )

        try:
            client = self._client_factory(cfg)
            domain = rec["domain"]
            cert_match = client.find_matching_certificate(domain, cfg.haproxy_frontend_uuid)
            if cert_match:
                cert_mode = cert_match["cert_mode"]
                cert_ref_id = cert_match["cert_ref_id"]
                acme_cert_uuid = cert_match.get("acme_cert_uuid", "")
            else:
                self.db.update_site_domain(
                    domain_id,
                    status="provisioning",
                    status_detail="Requesting HTTP-01 TLS certificate from OPNsense ACME Client...",
                )
                issued = client.ensure_acme_certificate(
                    domain=domain,
                    account_uuid=cfg.acme_account_uuid,
                    validation_uuid=cfg.acme_validation_uuid,
                    automation_uuid=cfg.acme_automation_uuid,
                    poll_timeout=cfg.acme_poll_timeout,
                )
                cert_mode = issued["cert_mode"]
                cert_ref_id = issued["cert_ref_id"]
                acme_cert_uuid = issued["acme_cert_uuid"]

            self.db.update_site_domain(
                domain_id,
                status="provisioning",
                cert_mode=cert_mode,
                cert_ref_id=cert_ref_id,
                acme_cert_uuid=acme_cert_uuid,
                status_detail="Configuring HAProxy routing rule and reloading...",
            )

            hp = client.provision_haproxy_route(
                domain=domain,
                backend_host=cfg.backend_host,
                backend_port=int(rec["site_port"]),
                frontend_uuid=cfg.haproxy_frontend_uuid,
                cert_ref_id=cert_ref_id,
                existing={
                    "haproxy_server_uuid": rec.get("haproxy_server_uuid", ""),
                    "haproxy_backend_uuid": rec.get("haproxy_backend_uuid", ""),
                    "haproxy_acl_uuid": rec.get("haproxy_acl_uuid", ""),
                    "haproxy_action_uuid": rec.get("haproxy_action_uuid", ""),
                },
            )
            self.db.update_site_domain(
                domain_id,
                haproxy_server_uuid=hp["haproxy_server_uuid"],
                haproxy_backend_uuid=hp["haproxy_backend_uuid"],
                haproxy_acl_uuid=hp["haproxy_acl_uuid"],
                haproxy_action_uuid=hp["haproxy_action_uuid"],
                status="provisioning",
                status_detail="Verifying live HTTPS connectivity...",
            )
            return self.verify_domain(domain_id)
        except Exception as exc:
            log.warning("OPNsense provisioning failed for domain %s: %s", rec.get("domain"), exc)
            return self.db.update_site_domain(
                domain_id,
                status="error",
                status_detail=str(exc),
            )

    def provision_domain_async(self, domain_id: int) -> None:
        thread = threading.Thread(
            target=self.provision_domain_sync,
            args=(domain_id,),
            name=f"hb-opnsense-{domain_id}",
            daemon=True,
        )
        thread.start()

    def verify_domain(self, domain_id: int) -> dict:
        rec = self.db.get_domain_by_id(domain_id)
        if not rec:
            raise OpnsenseError("Domain record not found.")
        cfg = self.get_config()
        res = self._verifier(
            rec["domain"],
            timeout=cfg.verify_timeout,
            fallback_host=cfg.opnsense_host,
        )
        return self.db.update_site_domain(
            domain_id,
            status="active" if res["active"] else "error",
            status_detail=res["detail"],
            last_verified_at=utc_now_iso(),
            last_http_status=res["http_status"],
            cert_not_after=res["cert_not_after"],
        )

    def sync_site_port_change(self, site_id: int, new_port: int) -> list[str]:
        domains = self.db.list_domains_for_site(site_id)
        if not domains:
            return []
        cfg = self.get_config()
        errors: list[str] = []
        if not cfg.credentials_configured:
            for d in domains:
                if d.get("haproxy_server_uuid"):
                    msg = "OPNsense credentials not configured; could not update HAProxy backend port."
                    self.db.update_site_domain(int(d["id"]), status="error", status_detail=msg)
                    errors.append(f"{d['domain']}: {msg}")
            return errors

        client = self._client_factory(cfg)
        for d in domains:
            srv_uuid = str(d.get("haproxy_server_uuid", "")).strip()
            if not srv_uuid:
                continue
            try:
                client.update_server_port(srv_uuid, new_port)
            except Exception as exc:
                msg = f"Failed updating HAProxy port to {new_port}: {exc}"
                self.db.update_site_domain(int(d["id"]), status="error", status_detail=msg)
                errors.append(f"{d['domain']}: {exc}")
        return errors

    def remove_domain(self, domain_id: int) -> None:
        rec = self.db.get_domain_by_id(domain_id)
        if not rec:
            return
        cfg = self.get_config()
        has_remote = any(
            rec.get(k)
            for k in ("haproxy_action_uuid", "haproxy_acl_uuid", "haproxy_backend_uuid", "haproxy_server_uuid", "acme_cert_uuid")
        )
        if has_remote and cfg.credentials_configured:
            cert_ref = str(rec.get("cert_ref_id", "")).strip()
            other_users = self.db.count_domains_using_cert_ref(cert_ref, exclude_domain_id=domain_id)
            detach_cert = (rec.get("cert_mode") == "acme") and bool(rec.get("acme_cert_uuid")) and (other_users == 0)
            client = self._client_factory(cfg)
            client.deprovision_domain(rec, cfg.haproxy_frontend_uuid, detach_cert=detach_cert)
        self.db.delete_site_domain(domain_id)

    def remove_all_domains_for_site(self, site_id: int) -> list[str]:
        errors: list[str] = []
        for d in self.db.list_domains_for_site(site_id):
            try:
                self.remove_domain(int(d["id"]))
            except Exception as exc:
                log.warning("Failed removing OPNsense resources for %s: %s", d.get("domain"), exc)
                errors.append(f"{d['domain']}: {exc}")
                self.db.delete_site_domain(int(d["id"]))
        return errors
