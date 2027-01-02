# OPNsense ACME & HAProxy Integration

## Least-Privilege Permissions Setup

Never grant `root` or `admins` privileges to HarborBox.

1. **Group** (`System → Access → Groups`): Create `harborbox-api` with **only**:
   - `Services: ACME Client`
   - `Services: HAProxy`
2. **User** (`System → Access → Users`): Create `harborbox-bot`, shell `/sbin/nologin`, member of `harborbox-api` only.
3. **API Key**: Generate an API key/secret under `harborbox-bot` → **API keys**. (OPNsense REST API uses the API key/secret, **not** the user's login password.)
4. **Verification**: Non-scoped endpoints such as `GET /api/core/firmware/status` must return `HTTP 403`.

## Configuration Split

- **Environment variables (`.env`, secrets & connection)**: `OPNSENSE_URL`, `OPNSENSE_API_KEY`, `OPNSENSE_API_SECRET`, `OPNSENSE_VERIFY_SSL`, `OPNSENSE_CA_BUNDLE`, `OPNSENSE_VERIFY_TIMEOUT`, `OPNSENSE_ACME_POLL_TIMEOUT`.
- **SQLite `app_settings` (non-secret UUIDs, editable via `/admin/proxy-guide`, env fallback)**: `opnsense_backend_host`, `opnsense_haproxy_frontend_uuid`, `opnsense_acme_account_uuid`, `opnsense_acme_validation_uuid`, `opnsense_acme_automation_uuid`, `opnsense_blocked_domains`.

## Verified OPNsense API Contracts (`panel/harborbox/opnsense.py`)

- **Discovery (`POST /api/.../search*`)**:
  - `/api/haproxy/settings/search_frontends`
  - `/api/acmeclient/accounts/search`
  - `/api/acmeclient/validations/search`
  - `/api/acmeclient/actions/search`
  - `/api/acmeclient/certificates/search`
- **ACME Client (HTTP-01)**:
  - Create: `POST /api/acmeclient/certificates/add` with `{"certificate": {"enabled": "1", "name": domain, "description": ..., "altNames": "", "account": account_uuid, "validationMethod": validation_uuid, "keyLength": "key_ec256", "autoRenewal": "1", "restartActions": automation_uuid}}`.
  - Sign: `POST /api/acmeclient/certificates/sign/{uuid}`.
  - Poll: `GET /api/acmeclient/certificates/get/{uuid}` until `statusCode == "200"` and `certRefId` is non-empty; fail cleanly on `statusCode` in `{"300", "400", "500"}` or timeout.
  - Delete: `POST /api/acmeclient/certificates/del/{uuid}` (only for HarborBox-created certs).
- **HAProxy Objects (prefix `hb_`)**:
  - Real Server: `add_server` / `set_server/{uuid}` (`type="static"`, `ssl="0"`, `sslVerify="0"`, `address=backend_host`, `port=str(backend_port)`).
  - Backend Pool: `add_backend` (`mode="http"`, `algorithm="roundrobin"`, `linkedServers=server_uuid`).
  - Condition/ACL: `add_acl` (`expression="hdr"`, `negate="0"`, `caseSensitive="0"`, `hdr=domain`).
  - Rule/Action: `add_action` (`testType="if"`, `linkedAcls=acl_uuid`, `operator="and"`, `type="use_backend"`, `use_backend=backend_uuid`).
  - Frontend Patch (serialized under `threading.Lock()`): `get_frontend/{uuid}` → append to `linkedActions` (and `ssl_certificates` when `cert_ref_id` is set) → partial `set_frontend/{uuid}` sending only modified CSV UUID lists.
  - Validate & Reload: `GET /api/haproxy/service/configtest` (empty/whitespace result is valid; roll back frontend linkage on alert/fatal/error) → `POST /api/haproxy/service/reconfigure`.
- **MVC Option Map Handling**: `_selected_keys()` and `_option_map()` handle both OPNsense `{uuid: {"value": label, "selected": 1|0}}` maps and CSV strings.

## Critical Safety Invariants

1. **Wildcard reuse first**: `find_matching_certificate()` checks selected `ssl_certificates`/`ssl_default_certificate` labels on the HAProxy frontend and enabled `statusCode == "200"` ACME certs using RFC 6125 single-level wildcard matching (`*.example.com` matches `app.example.com`, not `a.b.example.com` or `example.com`).
2. **Never delete pre-existing certs**: `find_matching_certificate()` always returns `acme_cert_uuid: ""`. `remove_domain()` sets `detach_cert = (cert_mode == "acme") and bool(acme_cert_uuid) and (other_users == 0)`, so shared/wildcard and pre-existing certs are never detached or deleted.
3. **Configtest rollback**: If `configtest` reports an error after patching the frontend, restore the prior `linkedActions` and `ssl_certificates` before raising `OpnsenseError`.
4. **Live verification**: `verify_domain_live()` checks TLS handshake on `:443` with SNI, verifies cert SAN/CN match and expiration via `cryptography.x509`, and performs an HTTPS `GET` (flagging `502`/`503`/`504` as errors). Falls back to `opnsense_host` with SNI only when DNS lookup fails.
5. **Port-change sync**: Changing a site's port updates every attached domain's HAProxy Real Server port via `set_server` + `configtest` + `reconfigure` and surfaces any sync failure in the UI/API.
6. **HTTP-01 requirement**: Port `80` must reach OPNsense's HTTP-01 validation handler and public DNS must resolve to OPNsense for new per-domain cert issuance.
