"""Runs all scanners on a project, merges their results and stores them."""
from __future__ import annotations

import logging
import re
import shutil
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import config, db, files, workspace
from .models import DEPENDENCY, SECRET, Finding, ToolFailed, ToolRun, ToolSkipped
from .tools import ScanContext, bandit_tool, betterleaks, complexity, dependencies, opengrep

log = logging.getLogger(__name__)

TOOLS = (opengrep, bandit_tool, betterleaks, dependencies, complexity)

# One scan at a time keeps the laptop responsive; later scans wait in a queue.
_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="scan")


def tool_versions() -> dict[str, dict[str, str]]:
    return {tool.NAME: {"label": tool.LABEL, "version": tool.version()} for tool in TOOLS}


def submit(scan_id: int) -> None:
    _executor.submit(_run_safely, scan_id)


def _run_safely(scan_id: int) -> None:
    try:
        run_scan(scan_id)
    except Exception as exc:  # the scan thread must never die silently
        log.exception("Scan %s failed", scan_id)
        db.update_scan(scan_id, status="failed", error=f"Unexpected error: {exc}", finished_at=db.now())


def run_scan(scan_id: int) -> None:
    scan = db.get_scan(scan_id)
    if scan is None:
        return
    root = Path(scan["target_path"])
    out_dir = config.TOOL_OUTPUT_DIR / str(scan_id)
    try:
        if not root.is_dir():
            raise ToolFailed(f"The folder to scan does not exist: {root}")
        db.update_scan(scan_id, status="running", started_at=db.now())
        inventory = files.inventory(root)
        db.update_scan(scan_id, inventory=inventory)
        out_dir.mkdir(parents=True, exist_ok=True)
        ctx = ScanContext(root=root, out_dir=out_dir, inventory=inventory)
        runs = {tool.NAME: ToolRun(tool.NAME, tool.LABEL) for tool in TOOLS}
        db.save_tool_runs(scan_id, runs)
        lock = threading.Lock()

        def execute(tool) -> list[Finding]:
            run = runs[tool.NAME]
            with lock:
                run.status = "running"
                db.save_tool_runs(scan_id, runs)
            started = time.monotonic()
            found: list[Finding] = []
            try:
                run.version = tool.version()
                found = tool.run(ctx)
                run.status, run.findings = "done", len(found)
                run.message = ctx.notes.get(tool.NAME, "")
            except ToolSkipped as exc:
                run.status, run.message = "skipped", str(exc)
            except ToolFailed as exc:
                run.status, run.message = "failed", str(exc)
            except Exception as exc:
                log.exception("%s crashed", tool.NAME)
                run.status, run.message = "failed", f"Unexpected error: {exc}"
            run.seconds = round(time.monotonic() - started, 1)
            with lock:
                db.save_tool_runs(scan_id, runs)
            return found

        with ThreadPoolExecutor(max_workers=len(TOOLS), thread_name_prefix="tool") as pool:
            results = list(pool.map(execute, TOOLS))

        findings = merge_duplicates([finding for group in results for finding in group])
        attach_snippets(root, findings)
        db.replace_findings(scan_id, findings)
        failed = [run for run in runs.values() if run.status == "failed"]
        if failed and len(failed) == len(runs):
            db.update_scan(scan_id, status="failed", finished_at=db.now(),
                           error="All scanners failed. See the details for each tool.")
        else:
            error = ("Some scanners failed: " + ", ".join(run.label for run in failed)) if failed else None
            db.update_scan(scan_id, status="done", finished_at=db.now(), error=error)
    except ToolFailed as exc:
        db.update_scan(scan_id, status="failed", finished_at=db.now(), error=str(exc))
    finally:
        files.clear_cache()
        shutil.rmtree(out_dir, ignore_errors=True)
        if scan.get("workspace_path"):
            # Uploaded code is deleted after the scan; the findings keep the needed snippets.
            workspace.remove_workspace(Path(scan["workspace_path"]))


def merge_duplicates(findings: list[Finding]) -> list[Finding]:
    """Combine reports of the same problem from different rules or tools.

    Two findings are merged when they are in the same file, describe the same weakness (CWE)
    and their line ranges overlap. Secrets on overlapping lines are always merged.
    """
    buckets: dict[tuple, list[Finding]] = defaultdict(list)
    for finding in findings:
        if finding.category == SECRET:
            key = (SECRET, finding.file)
        elif finding.cwe and finding.category != DEPENDENCY:
            key = (finding.category, finding.file, finding.cwe)
        else:
            key = (finding.category, finding.file, finding.rule_id, finding.title, finding.line)
        buckets[key].append(finding)
    merged: list[Finding] = []
    for items in buckets.values():
        items.sort(key=lambda f: (f.line, f.severity_rank))
        current: Finding | None = None
        for finding in items:
            if current is not None and finding.line <= max(current.end_line, current.line):
                current = _combine(current, finding)
            else:
                if current is not None:
                    merged.append(current)
                current = finding
        if current is not None:
            merged.append(current)
    return sorted(merged, key=lambda f: (f.severity_rank, f.category, f.file, f.line))


def _combine(first: Finding, second: Finding) -> Finding:
    keep, other = (second, first) if second.severity_rank < first.severity_rank else (first, second)
    reported = set(keep.extra.get("also_reported_by", [])) | set(other.extra.get("also_reported_by", []))
    reported.add(f"{other.tool}: {other.extra.get('rule_name') or other.rule_id}")
    keep.extra = {**keep.extra, "also_reported_by": sorted(reported)}
    keep.references = list(dict.fromkeys(keep.references + other.references))[:6]
    keep.line = min(keep.line, other.line)
    keep.end_line = max(keep.end_line, other.end_line, keep.line)
    return keep


_QUOTED = re.compile(r"""(["'`])((?:\\.|(?!\1).){4,}?)\1""")
_ASSIGNMENT = re.compile(
    r"(?i)((?:pass(?:word|wd)?|pwd|secret|token|api[-_]?key|key|auth|credential)[\w.-]*\s*[:=]\s*)([^\s'\"`,;]{4,})"
)
_LONG_TOKEN = re.compile(r"\b(?=[A-Za-z0-9+/_-]*\d)(?=[A-Za-z0-9+/_-]*[A-Za-z])[A-Za-z0-9+/_=-]{20,}\b")


def redact(text: str) -> str:
    """Hide values that look like secrets while keeping the code readable."""
    text = _QUOTED.sub(lambda m: m.group(1) + _mask(m.group(2)) + m.group(1), text)
    text = _ASSIGNMENT.sub(lambda m: m.group(1) + _mask(m.group(2)), text)
    return _LONG_TOKEN.sub(lambda m: _mask(m.group(0)), text)


def _mask(value: str) -> str:
    if value in ("REDACTED", "****") or value.endswith("****"):
        return value
    return value[:2] + "****"


def attach_snippets(root: Path, findings: list[Finding]) -> None:
    for finding in findings:
        if not finding.file or finding.line <= 0:
            continue
        if finding.category == SECRET:
            last = min(finding.end_line or finding.line, finding.line + 4)
            lines = files.raw_lines(root, finding.file, finding.line, last)
            match = finding.extra.get("match", "")
            start_col, end_col = finding.extra.get("start_column", 0), finding.extra.get("end_column", 0)
            if (len(lines) == 1 and match and lines[0].isascii() and 0 < start_col <= end_col <= len(lines[0])):
                # Betterleaks reports the (already redacted) match and its exact columns.
                lines[0] = lines[0][: start_col - 1] + match + lines[0][end_col:]
            finding.snippet_start = finding.line
            finding.snippet = "\n".join(files.clip(redact(line)) for line in lines)
            finding.message = redact(finding.message)
            finding.extra.pop("match", None)
        else:
            finding.snippet_start, finding.snippet = files.snippet(root, finding.file, finding.line, finding.end_line)
