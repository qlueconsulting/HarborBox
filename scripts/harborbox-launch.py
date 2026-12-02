#!/usr/bin/env python3
"""Launcher wrapper for HarborBox dynamic apps."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys

PROTECTED_KEYS = {"PORT", "HOST", "SITE_NAME"}


def parse_dotenv_file(dotenv_path: Path) -> dict[str, str]:
    """Parse simple KEY=VALUE lines from a .env file without shell execution."""
    parsed: dict[str, str] = {}
    if not dotenv_path.is_file():
        return parsed
    for raw_line in dotenv_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if not key:
            continue
        if len(val) >= 2 and ((val[0] == val[-1] == '"') or (val[0] == val[-1] == "'")):
            val = val[1:-1]
        parsed[key] = val
    return parsed


def build_launch_spec(site_id: int, data_dir: Path | None = None, base_env: dict[str, str] | None = None) -> tuple[Path, str, dict[str, str]]:
    """Load site env JSON, merge optional .env, prepend local bin paths, and return (work_dir, command, env)."""
    root_data = data_dir or Path(os.environ.get("HARBORBOX_DATA_DIR", "/data"))
    env_file = root_data / "generated" / "env" / f"site_{site_id}.json"
    if not env_file.is_file():
        raise FileNotFoundError(f"Missing site environment file: {env_file}")

    payload = json.loads(env_file.read_text(encoding="utf-8"))
    work_dir = Path(payload["work_dir"])
    command = str(payload.get("command", "")).strip()
    if not command:
        raise ValueError(f"No start_command configured for site {site_id}")

    env = dict(base_env if base_env is not None else os.environ)

    # Optional user .env inside work_dir (panel-managed keys & PORT take precedence)
    dotenv_vars = parse_dotenv_file(work_dir / ".env")
    for k, v in dotenv_vars.items():
        if k not in PROTECTED_KEYS:
            env[k] = v

    site_env = payload.get("env") or {}
    for k, v in site_env.items():
        env[str(k)] = str(v)

    extra_bins = [
        work_dir / ".venv" / "bin",
        work_dir / "node_modules" / ".bin",
        Path.home() / ".local" / "bin",
    ]
    existing_path = env.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    prefix_parts = [str(p) for p in extra_bins if p.is_dir()]
    if prefix_parts:
        env["PATH"] = os.pathsep.join(prefix_parts + [existing_path])

    return work_dir, command, env


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) != 1:
        print("Usage: harborbox-launch <site_id>", file=sys.stderr)
        return 2
    site_id = int(args[0])
    work_dir, command, env = build_launch_spec(site_id)
    os.chdir(work_dir)
    os.execvpe("/bin/bash", ["/bin/bash", "-lc", command], env)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
