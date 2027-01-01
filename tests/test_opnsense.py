"""Unit and integration tests for OPNsense ACME + HAProxy provisioning."""

from __future__ import annotations

import json
import re
from urllib.parse import urlparse

import httpx
import pytest

from harborbox.db import Database
from harborbox.opnsense import (
    KEY_ACME_ACCOUNT_UUID,
    KEY_ACME_AUTOMATION_UUID,
    KEY_ACME_VALIDATION_UUID,
    KEY_BACKEND_HOST,
    KEY_FRONTEND_UUID,
    OpnsenseClient,
    OpnsenseError,
    OpnsenseManager,
    OpnsenseRuntimeConfig,
    domain_matches_pattern,
)
from harborbox.security import generate_api_token, hash_linux_password, hash_panel_password


class FakeOpnsense:
    """In-memory mock of OPNsense os-haproxy and os-acme-client APIs."""

    def __init__(self, fail_configtest: bool = False, fail_acme_status: str = "", auth_status: int = 200) -> None:
        self.fail_configtest = fail_configtest
        self.fail_acme_status = fail_acme_status
        self.auth_status = auth_status
        self._seq = 0
        self.calls: list[tuple[str, str, dict | None]] = []

        self.frontends: dict[str, dict] = {
            "fe-https-1": {
                "name": "HTTPS_Public",
                "bind": "0.0.0.0:443",
                "ssl_enabled": "1",
                "linkedActions": {"existing-rule": {"value": "existing", "selected": 1}},
                "ssl_certificates": {"cert-wild": {"value": "*.apps.example.com (Wildcard)", "selected": 1}},
                "ssl_default_certificate": {"cert-default": {"value": "default.example.com", "selected": 1}},
            }
        }
        self.servers: dict[str, dict] = {}
        self.backends: dict[str, dict] = {}
        self.acls: dict[str, dict] = {}
        self.actions: dict[str, dict] = {}
        self.acme_accounts = [{"uuid": "acct-1", "name": "LetsEncrypt"}]
        self.acme_validations = [{"uuid": "val-http-1", "name": "HTTP01-HAProxy", "method": "http01"}]
        self.acme_actions = [{"uuid": "auto-reload-1", "name": "Reload HAProxy"}]
        self.acme_certs: dict[str, dict] = {}
        self._poll_counts: dict[str, int] = {}

    def _next_id(self, prefix: str) -> str:
        self._seq += 1
        return f"{prefix}-{self._seq}"

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        path = urlparse(str(request.url)).path
        self.calls.append((request.method, path, body))

        if self.auth_status != 200:
            return httpx.Response(self.auth_status, json={"message": "auth error"})

        # Discovery / searches
        if path == "/api/haproxy/settings/search_frontends":
            rows = [{"uuid": uid, "name": fe["name"], "bind": fe["bind"], "ssl_enabled": fe["ssl_enabled"]} for uid, fe in self.frontends.items()]
            return httpx.Response(200, json={"rows": rows})
        if path == "/api/acmeclient/accounts/search":
            return httpx.Response(200, json={"rows": self.acme_accounts})
        if path == "/api/acmeclient/validations/search":
            return httpx.Response(200, json={"rows": self.acme_validations})
        if path == "/api/acmeclient/actions/search":
            return httpx.Response(200, json={"rows": self.acme_actions})
        if path == "/api/acmeclient/certificates/search":
            return httpx.Response(200, json={"rows": list(self.acme_certs.values())})

        # ACME CRUD & sign
        if path == "/api/acmeclient/certificates/add":
            uid = self._next_id("acme")
            cert = dict(body["certificate"])
            cert.update({"uuid": uid, "statusCode": "100", "certRefId": ""})
            self.acme_certs[uid] = cert
            return httpx.Response(200, json={"result": "saved", "uuid": uid})
        if m := re.match(r"^/api/acmeclient/certificates/sign/([^/]+)$", path):
            uid = m.group(1)
            self._poll_counts[uid] = 0
            return httpx.Response(200, json={"status": "ok"})
        if m := re.match(r"^/api/acmeclient/certificates/get/([^/]+)$", path):
            uid = m.group(1)
            cert = self.acme_certs[uid]
            self._poll_counts[uid] = self._poll_counts.get(uid, 0) + 1
            if self.fail_acme_status:
                cert["statusCode"] = self.fail_acme_status
            elif self._poll_counts[uid] >= 1:
                cert["statusCode"] = "200"
                cert["certRefId"] = f"ref-{uid}"
            return httpx.Response(200, json={"certificate": cert})
        if m := re.match(r"^/api/acmeclient/certificates/del/([^/]+)$", path):
            self.acme_certs.pop(m.group(1), None)
            return httpx.Response(200, json={"result": "deleted"})

        # HAProxy CRUD
        if path == "/api/haproxy/settings/add_server":
            uid = self._next_id("srv")
            self.servers[uid] = dict(body["server"])
            return httpx.Response(200, json={"result": "saved", "uuid": uid})
        if m := re.match(r"^/api/haproxy/settings/set_server/([^/]+)$", path):
            self.servers[m.group(1)].update(body["server"])
            return httpx.Response(200, json={"result": "saved"})
        if m := re.match(r"^/api/haproxy/settings/del_server/([^/]+)$", path):
            self.servers.pop(m.group(1), None)
            return httpx.Response(200, json={"result": "deleted"})

        if path == "/api/haproxy/settings/add_backend":
            uid = self._next_id("be")
            self.backends[uid] = dict(body["backend"])
            return httpx.Response(200, json={"result": "saved", "uuid": uid})
        if m := re.match(r"^/api/haproxy/settings/del_backend/([^/]+)$", path):
            self.backends.pop(m.group(1), None)
            return httpx.Response(200, json={"result": "deleted"})

        if path == "/api/haproxy/settings/add_acl":
            uid = self._next_id("acl")
            self.acls[uid] = dict(body["acl"])
            return httpx.Response(200, json={"result": "saved", "uuid": uid})
        if m := re.match(r"^/api/haproxy/settings/del_acl/([^/]+)$", path):
            self.acls.pop(m.group(1), None)
            return httpx.Response(200, json={"result": "deleted"})

        if path == "/api/haproxy/settings/add_action":
            uid = self._next_id("act")
            self.actions[uid] = dict(body["action"])
            return httpx.Response(200, json={"result": "saved", "uuid": uid})
        if m := re.match(r"^/api/haproxy/settings/del_action/([^/]+)$", path):
            self.actions.pop(m.group(1), None)
            return httpx.Response(200, json={"result": "deleted"})

        if m := re.match(r"^/api/haproxy/settings/get_frontend/([^/]+)$", path):
            return httpx.Response(200, json={"frontend": self.frontends[m.group(1)]})
        if m := re.match(r"^/api/haproxy/settings/set_frontend/([^/]+)$", path):
            fe = self.frontends[m.group(1)]
            patch = body["frontend"]
            if "linkedActions" in patch:
                old_actions = fe.get("linkedActions", {})
                ids = [x for x in patch["linkedActions"].split(",") if x]
                fe["linkedActions"] = {
                    i: {"value": old_actions.get(i, {}).get("value", i), "selected": 1} for i in ids
                }
            if "ssl_certificates" in patch:
                old_certs = fe.get("ssl_certificates", {})
                ids = [x for x in patch["ssl_certificates"].split(",") if x]
                fe["ssl_certificates"] = {
                    i: {"value": old_certs.get(i, {}).get("value", i), "selected": 1} for i in ids
                }
            return httpx.Response(200, json={"result": "saved"})

        if path == "/api/haproxy/service/configtest":
            if self.fail_configtest:
                return httpx.Response(200, json={"result": "[ALERT] configuration file invalid"})
            return httpx.Response(200, json={"result": "Configuration file is valid"})
        if path == "/api/haproxy/service/reconfigure":
            return httpx.Response(200, json={"status": "ok"})

        return httpx.Response(404, json={"error": f"unhandled {path}"})


def _make_runtime_cfg() -> OpnsenseRuntimeConfig:
    return OpnsenseRuntimeConfig(
        url="https://opnsense.local",
        api_key="key123",
        api_secret="sec456",
        backend_host="192.168.1.50",
        haproxy_frontend_uuid="fe-https-1",
        acme_account_uuid="acct-1",
        acme_validation_uuid="val-http-1",
        acme_automation_uuid="auto-reload-1",
        verify_timeout=5,
        acme_poll_timeout=10,
    )


def test_domain_matches_pattern():
    assert domain_matches_pattern("app.example.com", "app.example.com") is True
    assert domain_matches_pattern("app.example.com", "*.example.com") is True
    assert domain_matches_pattern("a.b.example.com", "*.example.com") is False
    assert domain_matches_pattern("example.com", "*.example.com") is False
    assert domain_matches_pattern("APP.Example.COM", "*.example.com") is True


def test_opnsense_auth_errors():
    for code, expected in ((401, "401"), (403, "403")):
        fake = FakeOpnsense(auth_status=code)
        client = OpnsenseClient(_make_runtime_cfg(), transport=fake.transport())
        report = client.test_and_discover()
        assert report["ok"] is False
        assert any(expected in err for err in report["errors"])


def test_wildcard_fast_path_and_acme_issuance_and_cleanup(settings):
    db = Database(settings.db_path, settings)
    db.init_schema()
    db.set_app_settings(
        {
            KEY_BACKEND_HOST: "192.168.1.50",
            KEY_FRONTEND_UUID: "fe-https-1",
            KEY_ACME_ACCOUNT_UUID: "acct-1",
            KEY_ACME_VALIDATION_UUID: "val-http-1",
            KEY_ACME_AUTOMATION_UUID: "auto-reload-1",
        }
    )
    settings.opnsense_url = "https://opnsense.local"
    settings.opnsense_api_key = "k"
    settings.opnsense_api_secret = "s"

    user = db.create_user(
        username="alice",
        role="user",
        password_hash=hash_panel_password("AlicePass1!"),
        linux_password_hash=hash_linux_password("AlicePass1!", dry_run=True),
        api_token=generate_api_token(),
    )
    site = db.create_site(user["id"], "web", port=8100, mode="static")

    fake = FakeOpnsense()
    mgr = OpnsenseManager(
        settings,
        db,
        client_factory=lambda cfg: OpnsenseClient(cfg, transport=fake.transport()),
        verifier=lambda domain, timeout=10, fallback_host="": {
            "active": True,
            "http_status": 200,
            "cert_not_after": "2027-06-01T00:00:00Z",
            "detail": "Verified HTTPS (HTTP 200).",
        },
    )

    # 1. Wildcard fast-path: blog.apps.example.com matches *.apps.example.com -> no ACME add/sign!
    d_wild = db.create_site_domain(site["id"], "blog.apps.example.com")
    res_wild = mgr.provision_domain_sync(d_wild["id"])
    assert res_wild["status"] == "active"
    assert res_wild["cert_mode"] == "wildcard"
    assert res_wild["cert_ref_id"] == "cert-wild"
    assert not any(p.startswith("/api/acmeclient/certificates/add") for _, p, _ in fake.calls)
    assert res_wild["haproxy_action_uuid"] in fake.frontends["fe-https-1"]["linkedActions"]

    # 2. Separate domain: custom.other.org triggers ACME HTTP-01 issuance & attaches cert
    d_acme = db.create_site_domain(site["id"], "custom.other.org")
    res_acme = mgr.provision_domain_sync(d_acme["id"])
    assert res_acme["status"] == "active"
    assert res_acme["cert_mode"] == "acme"
    assert res_acme["acme_cert_uuid"] in fake.acme_certs
    assert res_acme["cert_ref_id"] in fake.frontends["fe-https-1"]["ssl_certificates"]

    # 3. Port change updates BOTH HAProxy servers automatically
    errs = mgr.sync_site_port_change(site["id"], 8111)
    assert errs == []
    assert fake.servers[res_wild["haproxy_server_uuid"]]["port"] == "8111"
    assert fake.servers[res_acme["haproxy_server_uuid"]]["port"] == "8111"

    # 4. Removing wildcard domain preserves cert-wild on frontend
    mgr.remove_domain(d_wild["id"])
    assert "cert-wild" in fake.frontends["fe-https-1"]["ssl_certificates"]
    assert res_wild["haproxy_server_uuid"] not in fake.servers

    # 5. Removing ACME domain detaches and deletes its dedicated ACME cert
    mgr.remove_domain(d_acme["id"])
    assert res_acme["cert_ref_id"] not in fake.frontends["fe-https-1"]["ssl_certificates"]
    assert res_acme["acme_cert_uuid"] not in fake.acme_certs


def test_configtest_failure_rolls_back_frontend():
    fake = FakeOpnsense(fail_configtest=True)
    client = OpnsenseClient(_make_runtime_cfg(), transport=fake.transport())
    with pytest.raises(OpnsenseError, match="configtest failed"):
        client.provision_haproxy_route(
            domain="bad.example.com",
            backend_host="192.168.1.50",
            backend_port=8100,
            frontend_uuid="fe-https-1",
            cert_ref_id="cert-new",
        )
    # Rollback restored original linkedActions and ssl_certificates
    assert list(fake.frontends["fe-https-1"]["linkedActions"].keys()) == ["existing-rule"]
    assert list(fake.frontends["fe-https-1"]["ssl_certificates"].keys()) == ["cert-wild"]


def test_acme_issuance_failure_message():
    fake = FakeOpnsense(fail_acme_status="400")
    client = OpnsenseClient(_make_runtime_cfg(), transport=fake.transport())
    with pytest.raises(OpnsenseError, match="statusCode=400"):
        client.ensure_acme_certificate(
            domain="fail.other.org",
            account_uuid="acct-1",
            validation_uuid="val-http-1",
            poll_timeout=5,
            poll_interval=0.01,
        )
