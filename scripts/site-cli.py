#!/usr/bin/env python3
"""HarborBox per-user CLI (`site`) backed by the local HarborBox REST API."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


class CliClient:
    """Minimal stdlib HTTP client for HarborBox /api/v1."""

    def __init__(self, base_url: str | None = None, token: str | None = None) -> None:
        self.base_url = (base_url or os.environ.get("HARBORBOX_API_URL") or "http://127.0.0.1:8000").rstrip("/")
        self.token = token if token is not None else self._load_token()

    @staticmethod
    def _load_token() -> str:
        env_tok = os.environ.get("HARBORBOX_TOKEN", "").strip()
        if env_tok:
            return env_tok
        token_file = Path.home() / ".harborbox-token"
        if token_file.is_file():
            tok = token_file.read_text(encoding="utf-8").strip()
            if tok:
                return tok
        raise RuntimeError("No HarborBox token found (~/.harborbox-token missing). Contact your admin or check Account in Web UI.")

    def request(self, method: str, path: str, body: dict | None = None) -> dict:
        url = f"{self.base_url}{path}"
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/json",
        }
        data: bytes | None = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            raw_err = exc.read().decode("utf-8", errors="replace")
            try:
                detail = json.loads(raw_err).get("detail", raw_err)
            except json.JSONDecodeError:
                detail = raw_err
            raise RuntimeError(f"HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Failed to connect to HarborBox API ({self.base_url}): {exc.reason}") from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="site", description="Manage your HarborBox websites and apps.")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list", help="List your assigned sites and ports")
    sub.add_parser("ports", help="Show available ports in the configured range")

    p_create = sub.add_parser("create", help="Create and configure a new site")
    p_create.add_argument("name", help="Site name (folder under ~/sites/<name>)")
    p_create.add_argument("--port", type=int, default=None, help="Port to assign (defaults to next free)")
    p_create.add_argument("--mode", choices=["static", "app"], default="static", help="Serving mode (default: static)")
    p_create.add_argument("--cmd", dest="start_command", default="", help="Start command (required if mode=app)")
    p_create.add_argument("--static-dir", dest="static_dir", default="public", help="Static directory relative to site root")
    p_create.add_argument("--work-dir", dest="work_dir", default=".", help="Working directory relative to site root")
    p_create.add_argument("--spa", dest="spa_fallback", action="store_true", help="Enable SPA index.html fallback")
    p_create.add_argument("--no-auto-start", dest="auto_start", action="store_false", default=True, help="Disable auto-start on boot")

    p_delete = sub.add_parser("delete", help="Remove a site binding and release its port (keeps files on disk)")
    p_delete.add_argument("name", help="Site name")

    for act in ("status", "start", "stop", "restart"):
        p = sub.add_parser(act, help=f"{act.capitalize()} a site")
        p.add_argument("name", help="Site name")

    p_logs = sub.add_parser("logs", help="View site stdout/stderr logs")
    p_logs.add_argument("name", help="Site name")
    p_logs.add_argument("-n", "--lines", type=int, default=80, help="Number of lines (default: 80)")
    p_logs.add_argument("--stream", choices=["both", "stdout", "stderr"], default="both")
    p_logs.add_argument("-f", "--follow", action="store_true", help="Poll for new log lines")

    p_cfg = sub.add_parser("config", help="Update site port, mode, start command, or directories")
    p_cfg.add_argument("name", help="Site name")
    p_cfg.add_argument("--port", type=int, default=None, help="Reassign site port")
    p_cfg.add_argument("--mode", choices=["static", "app"], help="Serving mode")
    p_cfg.add_argument("--cmd", dest="start_command", help="Start command (for app mode)")
    p_cfg.add_argument("--static-dir", dest="static_dir", help="Static directory relative to site root")
    p_cfg.add_argument("--work-dir", dest="work_dir", help="Working directory relative to site root")
    spa_group = p_cfg.add_mutually_exclusive_group()
    spa_group.add_argument("--spa", dest="spa_fallback", action="store_true", default=None, help="Enable SPA index.html fallback")
    spa_group.add_argument("--no-spa", dest="spa_fallback", action="store_false", help="Disable SPA fallback")
    auto_group = p_cfg.add_mutually_exclusive_group()
    auto_group.add_argument("--auto-start", dest="auto_start", action="store_true", default=None, help="Auto-start on boot")
    auto_group.add_argument("--no-auto-start", dest="auto_start", action="store_false", help="Disable auto-start")

    p_env = sub.add_parser("env", help="Manage site environment variables")
    env_sub = p_env.add_subparsers(dest="env_cmd", required=True)

    p_env_list = env_sub.add_parser("list", help="List environment variables")
    p_env_list.add_argument("name", help="Site name")

    p_env_set = env_sub.add_parser("set", help="Set environment variable (KEY=VALUE)")
    p_env_set.add_argument("name", help="Site name")
    p_env_set.add_argument("assignment", help="KEY=VALUE")

    p_env_unset = env_sub.add_parser("unset", help="Remove environment variable")
    p_env_unset.add_argument("name", help="Site name")
    p_env_unset.add_argument("key", help="Variable name")

    p_dom = sub.add_parser("domain", help="Manage custom domains via OPNsense ACME & HAProxy")
    dom_sub = p_dom.add_subparsers(dest="domain_cmd", required=True)

    p_dom_list = dom_sub.add_parser("list", help="List custom domains attached to a site")
    p_dom_list.add_argument("name", help="Site name")

    p_dom_add = dom_sub.add_parser("add", help="Attach a domain/subdomain and provision TLS + HAProxy")
    p_dom_add.add_argument("name", help="Site name")
    p_dom_add.add_argument("domain", help="Domain or subdomain (e.g. app.example.com)")
    p_dom_add.add_argument("--no-wait", dest="wait", action="store_false", default=True, help="Queue provisioning and return immediately")

    p_dom_verify = dom_sub.add_parser("verify", help="Verify live HTTPS & routing for a domain")
    p_dom_verify.add_argument("name", help="Site name")
    p_dom_verify.add_argument("domain", help="Domain or subdomain")

    p_dom_rm = dom_sub.add_parser("remove", help="Remove a domain and clean up its OPNsense HAProxy route")
    p_dom_rm.add_argument("name", help="Site name")
    p_dom_rm.add_argument("domain", help="Domain or subdomain")

    return parser


def run_cli(argv: list[str] | None = None, client: CliClient | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cli = client or CliClient()

    if args.command == "list":
        data = cli.request("GET", "/api/v1/sites")
        sites = data.get("sites", [])
        if not sites:
            print("No sites assigned.")
            return 0
        print(f"{'NAME':<18} {'PORT':<7} {'MODE':<8} {'STATUS':<12} {'DETAIL'}")
        for s in sites:
            st = s.get("status", {})
            print(f"{s['name']:<18} {s['port']:<7} {s['mode']:<8} {st.get('state', '?'):<12} {st.get('detail', '')}")
        return 0

    if args.command == "ports":
        data = cli.request("GET", "/api/v1/ports")
        avail = data.get("available_ports", [])
        print(
            f"Range:     {data['port_range_start']}-{data['port_range_end']} "
            f"({data['available_count']}/{data['total_count']} free)"
        )
        print("Available: " + (", ".join(str(p) for p in avail) if avail else "(none)"))
        return 0

    if args.command == "create":
        payload: dict = {
            "name": args.name,
            "mode": args.mode,
            "start_command": args.start_command,
            "static_dir": args.static_dir,
            "work_dir": args.work_dir,
            "spa_fallback": args.spa_fallback,
            "auto_start": args.auto_start,
        }
        if args.port is not None:
            payload["port"] = args.port
        created = cli.request("POST", "/api/v1/sites", body=payload)
        print(
            f"Created {created['name']}: port={created['port']} mode={created['mode']} "
            f"dir=~/sites/{created['name']}"
        )
        return 0

    if args.command == "delete":
        res = cli.request("DELETE", f"/api/v1/sites/{urllib.parse.quote(args.name)}")
        print(f"Removed site {res.get('site', args.name)} (released port {res.get('port', '?')}; files on disk preserved).")
        return 0

    if args.command == "status":
        s = cli.request("GET", f"/api/v1/sites/{urllib.parse.quote(args.name)}")
        st = s.get("status", {})
        print(f"Site:   {s['name']}")
        print(f"Port:   {s['port']}")
        print(f"Mode:   {s['mode']}")
        print(f"Status: {st.get('state', '?')} {st.get('detail', '')}".strip())
        if s["mode"] == "app":
            print(f"Cmd:    {s.get('start_command', '')}")
            print(f"Dir:    ~/sites/{s['name']}/{s.get('work_dir', '.')}")
        else:
            print(f"Root:   ~/sites/{s['name']}/{s.get('static_dir', 'public')}")
        return 0

    if args.command in {"start", "stop", "restart"}:
        res = cli.request("POST", f"/api/v1/sites/{urllib.parse.quote(args.name)}/{args.command}")
        st = res.get("status", {})
        print(f"{res.get('site')}: {args.command} -> {st.get('state', 'OK')}")
        return 0

    if args.command == "logs":
        q = urllib.parse.urlencode({"lines": args.lines, "stream": args.stream})
        path = f"/api/v1/sites/{urllib.parse.quote(args.name)}/logs?{q}"
        if not args.follow:
            data = cli.request("GET", path)
            if data.get("stdout"):
                print("=== stdout ===")
                print(data["stdout"], end="" if data["stdout"].endswith("\n") else "\n")
            if data.get("stderr"):
                print("=== stderr ===")
                print(data["stderr"], end="" if data["stderr"].endswith("\n") else "\n")
            if not data.get("stdout") and not data.get("stderr"):
                print("(no log output yet)")
            return 0

        last_out, last_err = "", ""
        try:
            while True:
                data = cli.request("GET", path)
                out = data.get("stdout", "")
                err = data.get("stderr", "")
                if out != last_out:
                    diff = out[len(last_out):] if out.startswith(last_out) else out
                    if diff:
                        print(diff, end="", flush=True)
                    last_out = out
                if err != last_err:
                    diff = err[len(last_err):] if err.startswith(last_err) else err
                    if diff:
                        print(diff, end="", file=sys.stderr, flush=True)
                    last_err = err
                time.sleep(1.5)
        except KeyboardInterrupt:
            return 0

    if args.command == "config":
        payload: dict = {}
        for field in ("port", "mode", "start_command", "static_dir", "work_dir", "spa_fallback", "auto_start"):
            val = getattr(args, field)
            if val is not None:
                payload[field] = val
        if not payload:
            print("No config flags provided. Use --port, --mode, --cmd, --static-dir, --work-dir, --spa, etc.", file=sys.stderr)
            return 2
        updated = cli.request("PATCH", f"/api/v1/sites/{urllib.parse.quote(args.name)}/config", body=payload)
        print(f"Updated {updated['name']}: mode={updated['mode']} port={updated['port']} status={updated.get('status', {}).get('state', '?')}")
        return 0

    if args.command == "env":
        site_q = urllib.parse.quote(args.name)
        if args.env_cmd == "list":
            data = cli.request("GET", f"/api/v1/sites/{site_q}/env")
            print(f"PORT={data['port']} (managed)")
            for k, v in sorted((data.get("env") or {}).items()):
                print(f"{k}={v}")
            return 0
        if args.env_cmd == "set":
            if "=" not in args.assignment:
                print("Expected KEY=VALUE format.", file=sys.stderr)
                return 2
            key, val = args.assignment.split("=", 1)
            cli.request("PUT", f"/api/v1/sites/{site_q}/env/{urllib.parse.quote(key)}", body={"value": val})
            print(f"Set {key} on {args.name}. Restart app if running.")
            return 0
        if args.env_cmd == "unset":
            cli.request("DELETE", f"/api/v1/sites/{site_q}/env/{urllib.parse.quote(args.key)}")
            print(f"Unset {args.key} on {args.name}.")
            return 0

    if args.command == "domain":
        site_q = urllib.parse.quote(args.name)
        if args.domain_cmd == "list":
            data = cli.request("GET", f"/api/v1/sites/{site_q}/domains")
            domains = data.get("domains", [])
            if not domains:
                print("No domains attached.")
                return 0
            print(f"{'DOMAIN':<32} {'STATUS':<14} {'CERT':<10} {'DETAIL'}")
            for d in domains:
                print(f"{d['domain']:<32} {d['status']:<14} {d.get('cert_mode', ''):<10} {d.get('status_detail', '')}")
            return 0
        if args.domain_cmd == "add":
            res = cli.request(
                "POST",
                f"/api/v1/sites/{site_q}/domains",
                body={"domain": args.domain, "wait": args.wait},
            )
            print(f"{res['domain']}: status={res['status']} cert={res.get('cert_mode', '')} {res.get('status_detail', '')}".strip())
            return 0
        if args.domain_cmd == "verify":
            dom_q = urllib.parse.quote(args.domain)
            res = cli.request("POST", f"/api/v1/sites/{site_q}/domains/{dom_q}/verify")
            print(f"{res['domain']}: status={res['status']} {res.get('status_detail', '')}".strip())
            return 0
        if args.domain_cmd == "remove":
            dom_q = urllib.parse.quote(args.domain)
            res = cli.request("DELETE", f"/api/v1/sites/{site_q}/domains/{dom_q}")
            print(f"Removed domain {res.get('domain', args.domain)} from {res.get('site', args.name)}.")
            return 0

    return 0


def main() -> int:
    try:
        return run_cli()
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
