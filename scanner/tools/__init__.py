"""Wrappers around the scanners. Each one turns a tool's output into Finding objects."""
from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from ..models import ToolFailed


@dataclass
class ScanContext:
    root: Path
    out_dir: Path
    inventory: dict
    notes: dict[str, str] = field(default_factory=dict)

    def has_language(self, *names: str) -> bool:
        languages = self.inventory.get("languages", {})
        return any(name in languages for name in names)


def run_process(args: list[str], cwd: Path, timeout: int, env: dict | None = None) -> subprocess.CompletedProcess:
    """Run a scanner without a shell and with a time limit."""
    full_env = {**os.environ, **(env or {})}
    try:
        return subprocess.run(
            args,
            cwd=cwd,
            env=full_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise ToolFailed(f"Program not found: {args[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise ToolFailed(f"Stopped after {timeout // 60} minutes (time limit reached).") from exc
    except OSError as exc:
        raise ToolFailed(f"Could not start {Path(args[0]).name}: {exc}") from exc


def tail(text: str, lines: int = 6) -> str:
    kept = [line for line in (text or "").strip().splitlines() if line.strip()]
    return "\n".join(kept[-lines:])


_VERSION_RE = re.compile(r"\b(\d+\.\d+(?:\.\d+)?)\b")


def tool_version(args: list[str], env: dict | None = None) -> str:
    """Run a '--version' style command and return just the version number ('' if it fails)."""
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
                              encoding="utf-8", errors="replace", check=False, env={**os.environ, **(env or {})})
    except (OSError, subprocess.TimeoutExpired):
        return ""
    if proc.returncode != 0:
        return ""
    match = _VERSION_RE.search(proc.stdout or proc.stderr or "")
    return match.group(1) if match else ""
