"""SQLite storage for scans and findings."""
from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from . import config
from .models import SEVERITIES, Finding, ToolRun

_lock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    source_type TEXT NOT NULL,
    source_label TEXT NOT NULL,
    target_path TEXT NOT NULL,
    workspace_path TEXT,
    status TEXT NOT NULL DEFAULT 'queued',
    error TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    inventory TEXT NOT NULL DEFAULT '{}',
    tool_runs TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    tool TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    severity TEXT NOT NULL,
    severity_rank INTEGER NOT NULL,
    category TEXT NOT NULL,
    cwe TEXT,
    owasp TEXT,
    confidence TEXT,
    file TEXT,
    line INTEGER,
    end_line INTEGER,
    snippet TEXT,
    snippet_start INTEGER,
    fix TEXT,
    refs TEXT NOT NULL DEFAULT '[]',
    extra TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'open'
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id, severity_rank, category);
"""

FINDING_STATUSES = ("open", "false_positive")


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _connect(path: Path = None) -> sqlite3.Connection:
    conn = sqlite3.connect(path or config.DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@contextmanager
def connection():
    conn = _connect()
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init() -> None:
    config.ensure_dirs()
    with connection() as conn:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(SCHEMA)


def _scan_dict(row: sqlite3.Row | None) -> dict | None:
    if row is None:
        return None
    scan = dict(row)
    scan["inventory"] = json.loads(scan["inventory"] or "{}")
    scan["tool_runs"] = json.loads(scan["tool_runs"] or "{}")
    return scan


def create_scan(name: str, source_type: str, source_label: str, target_path: Path,
                workspace_path: Path | None = None) -> int:
    with _lock, connection() as conn:
        cur = conn.execute(
            "INSERT INTO scans (name, source_type, source_label, target_path, workspace_path, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (name, source_type, source_label, str(target_path),
             str(workspace_path) if workspace_path else None, now()),
        )
        return int(cur.lastrowid)


def get_scan(scan_id: int) -> dict | None:
    with connection() as conn:
        return _scan_dict(conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone())


def list_scans(limit: int = 200) -> list[dict]:
    with connection() as conn:
        rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        counts = conn.execute(
            "SELECT scan_id, severity, COUNT(*) AS n FROM findings WHERE status = 'open'"
            " GROUP BY scan_id, severity"
        ).fetchall()
    by_scan: dict[int, dict[str, int]] = {}
    for row in counts:
        by_scan.setdefault(row["scan_id"], {})[row["severity"]] = row["n"]
    scans = []
    for row in rows:
        scan = _scan_dict(row)
        scan["severity_counts"] = {sev: by_scan.get(scan["id"], {}).get(sev, 0) for sev in SEVERITIES}
        scans.append(scan)
    return scans


def update_scan(scan_id: int, **fields) -> None:
    if not fields:
        return
    for key in ("inventory", "tool_runs"):
        if key in fields and not isinstance(fields[key], str):
            fields[key] = json.dumps(fields[key])
    columns = ", ".join(f"{key} = ?" for key in fields)
    with _lock, connection() as conn:
        conn.execute(f"UPDATE scans SET {columns} WHERE id = ?", (*fields.values(), scan_id))


def save_tool_runs(scan_id: int, runs: dict[str, ToolRun]) -> None:
    update_scan(scan_id, tool_runs={name: vars(run) for name, run in runs.items()})


def delete_scan(scan_id: int) -> None:
    with _lock, connection() as conn:
        conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))


def mark_interrupted_scans() -> None:
    """Scans that were running when the tool was closed can never finish."""
    with _lock, connection() as conn:
        conn.execute(
            "UPDATE scans SET status = 'failed', finished_at = ?,"
            " error = 'The scan was interrupted because the tool was closed. Please run it again.'"
            " WHERE status IN ('queued', 'running')",
            (now(),),
        )


def replace_findings(scan_id: int, findings: list[Finding]) -> None:
    rows = [
        (
            scan_id, f.tool, f.rule_id, f.title, f.message, f.severity, f.severity_rank, f.category,
            f.cwe, f.owasp, f.confidence, f.file, f.line, f.end_line, f.snippet, f.snippet_start,
            f.fix, json.dumps(f.references), json.dumps(f.extra),
        )
        for f in findings
    ]
    with _lock, connection() as conn:
        conn.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
        conn.executemany(
            "INSERT INTO findings (scan_id, tool, rule_id, title, message, severity, severity_rank,"
            " category, cwe, owasp, confidence, file, line, end_line, snippet, snippet_start, fix,"
            " refs, extra) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            rows,
        )


def _finding_dict(row: sqlite3.Row) -> dict:
    finding = dict(row)
    finding["refs"] = json.loads(finding["refs"] or "[]")
    finding["extra"] = json.loads(finding["extra"] or "{}")
    return finding


def _filter_sql(scan_id: int, filters: dict) -> tuple[str, list]:
    clauses = ["scan_id = ?"]
    params: list = [scan_id]
    for column in ("severity", "category", "tool", "status"):
        value = filters.get(column)
        if value:
            clauses.append(f"{column} = ?")
            params.append(value)
    if filters.get("owasp"):
        clauses.append("owasp LIKE ?")
        params.append(filters["owasp"] + "%")
    text = (filters.get("q") or "").strip()
    if text:
        like = f"%{text}%"
        clauses.append("(title LIKE ? OR message LIKE ? OR file LIKE ? OR rule_id LIKE ? OR cwe LIKE ?)")
        params.extend([like] * 5)
    return " AND ".join(clauses), params


def find_findings(scan_id: int, filters: dict, offset: int = 0, limit: int = 50) -> tuple[list[dict], int]:
    where, params = _filter_sql(scan_id, filters)
    with connection() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM findings WHERE {where}", params).fetchone()[0]
        rows = conn.execute(
            f"SELECT * FROM findings WHERE {where}"
            " ORDER BY severity_rank, category, file, line, id LIMIT ? OFFSET ?",
            (*params, limit, offset),
        ).fetchall()
    return [_finding_dict(row) for row in rows], total


def all_findings(scan_id: int) -> list[dict]:
    with connection() as conn:
        rows = conn.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY severity_rank, category, file, line, id",
            (scan_id,),
        ).fetchall()
    return [_finding_dict(row) for row in rows]


def summary(scan_id: int) -> dict:
    """Counts used by the dashboard charts (false positives are excluded)."""
    with connection() as conn:
        def grouped(column: str) -> dict:
            rows = conn.execute(
                f"SELECT {column} AS key, COUNT(*) AS n FROM findings"
                " WHERE scan_id = ? AND status = 'open' GROUP BY key ORDER BY n DESC",
                (scan_id,),
            ).fetchall()
            return {row["key"]: row["n"] for row in rows if row["key"]}

        severity = grouped("severity")
        result = {
            "severity": {sev: severity.get(sev, 0) for sev in SEVERITIES},
            "category": grouped("category"),
            "owasp": dict(sorted(grouped("owasp").items())),
            "tool": grouped("tool"),
            "total": sum(severity.values()),
        }
        files = conn.execute(
            "SELECT file, COUNT(*) AS n FROM findings WHERE scan_id = ? AND status = 'open'"
            " AND file != '' AND category != 'Bad practice' GROUP BY file ORDER BY n DESC LIMIT 10",
            (scan_id,),
        ).fetchall()
        result["top_files"] = [(row["file"], row["n"]) for row in files]
        result["false_positives"] = conn.execute(
            "SELECT COUNT(*) FROM findings WHERE scan_id = ? AND status = 'false_positive'", (scan_id,)
        ).fetchone()[0]
    return result


def set_finding_status(finding_id: int, status: str) -> dict | None:
    if status not in FINDING_STATUSES:
        raise ValueError("Unknown status")
    with _lock, connection() as conn:
        conn.execute("UPDATE findings SET status = ? WHERE id = ?", (status, finding_id))
        row = conn.execute("SELECT id, scan_id, status FROM findings WHERE id = ?", (finding_id,)).fetchone()
    return dict(row) if row else None
