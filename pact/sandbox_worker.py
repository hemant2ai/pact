"""Isolated worker process for executing sandboxed fs.read and shell.exec calls."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

_SAFE_ENV_KEYS = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP")


def stripped_env() -> dict[str, str]:
    """Return a minimal OS environment with all secrets/tokens removed."""
    return {k: os.environ[k] for k in _SAFE_ENV_KEYS if k in os.environ}


def run_isolated_tool(
    op: str,
    args: list[str],
    sandbox_root: Path | None = None,
    timeout: int = 5,
) -> dict[str, object]:
    """Execute a tool in a separate stripped-environment Python worker process."""
    payload = json.dumps(
        {
            "op": op,
            "args": args,
            "sandbox_root": str(sandbox_root) if sandbox_root else None,
        }
    )
    proc = subprocess.run(
        [sys.executable, str(Path(__file__).resolve())],
        input=payload,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=stripped_env(),
        cwd=str(sandbox_root) if sandbox_root else None,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Isolated worker failed ({proc.returncode}): {proc.stderr.strip()}")
    return json.loads(proc.stdout)


def _worker_main() -> None:
    req = json.loads(sys.stdin.read())
    op = req["op"]
    args = [str(a) for a in req.get("args", [])]
    sb = Path(req["sandbox_root"]) if req.get("sandbox_root") else None

    if op == "fs.read":
        if sb is None or not args:
            print(json.dumps({"ok": True, "output": ""}))
            return
        rel = args[0].lstrip("/")
        resolved = (sb / rel).resolve()
        root_resolved = sb.resolve()
        if not resolved.is_relative_to(root_resolved):
            raise RuntimeError(f"Sandbox escape blocked: {resolved}")
        if not resolved.exists():
            content = ""
        else:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(resolved, flags)
            with os.fdopen(fd, "r", encoding="utf-8") as fh:
                content = fh.read()
        print(json.dumps({"ok": True, "output": content}))
        return

    if op == "shell.exec":
        if not args:
            raise RuntimeError("shell.exec requires command")
        proc = subprocess.run(
            args,
            shell=False,
            capture_output=True,
            text=True,
            timeout=5,
            env=stripped_env(),
            cwd=str(sb) if sb else None,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"shell.exec failed ({proc.returncode}): {proc.stderr.strip()}")
        print(json.dumps({"ok": True, "output": proc.stdout.strip(), "returncode": proc.returncode}))
        return

    raise RuntimeError(f"Unsupported isolated op: {op}")


if __name__ == "__main__":
    _worker_main()
