"""Opengrep: pattern and taint analysis for SQL injection, XSS and many other issues."""
from __future__ import annotations

import json
import re
from functools import lru_cache

from .. import config, taxonomy
from ..files import relative
from ..models import BAD_PRACTICE, SECRET, SECURITY, Finding, ToolFailed, lower_severity
from . import ScanContext, run_process, tail, tool_version

NAME = "opengrep"
LABEL = "Opengrep (code vulnerabilities and bad practices)"

# Opengrep already skips node_modules, build, dist, vendor, test, tests and minified files.
_EXTRA_EXCLUDES = tuple(sorted(config.EXCLUDED_DIRS | config.TEST_DIRS)) + config.TEST_FILE_GLOBS
_RULE_PREFIX = re.compile(r"^(?:.*\.)?rules\.opengrep\.")
_SECRET_CWES = {259, 321, 798}
_BASE_SEVERITY = {
    "CRITICAL": "Critical", "ERROR": "High", "HIGH": "High", "WARNING": "Medium", "MEDIUM": "Medium",
    "INFO": "Low", "LOW": "Low", "INVENTORY": "Info", "EXPERIMENT": "Info",
}
_QUALITY_SEVERITY = {"Critical": "Medium", "High": "Medium", "Medium": "Low", "Low": "Info", "Info": "Info"}
# Rules that fire on almost every line of some files. They stay in the results as hints.
_HINT_RULES = {
    # Flags every version range in package.json, even when a lock file pins the versions.
    "json.npm.security.package-dependencies-check",
}


def _env() -> dict:
    # Opengrep stops at start-up if XDG_CONFIG_HOME points to a missing folder, so give it its own.
    folder = config.DATA_DIR / "opengrep-config"
    folder.mkdir(parents=True, exist_ok=True)
    return {"XDG_CONFIG_HOME": str(folder)}


@lru_cache(maxsize=1)
def version() -> str:
    exe = config.tool_executable(NAME)
    return tool_version([str(exe), "--version"], env=_env()) if exe else ""


def _as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _severity(raw: str, meta: dict, security: bool) -> str:
    severity = _BASE_SEVERITY.get(str(raw).upper(), "Medium")
    if not security:
        return _QUALITY_SEVERITY[severity]
    impact = str(meta.get("impact", "")).upper()
    likelihood = str(meta.get("likelihood", "")).upper()
    confidence = str(meta.get("confidence", "")).upper()
    if severity == "High" and impact == "HIGH" and likelihood == "HIGH" and confidence != "LOW":
        return "Critical"
    subcategories = [str(s).lower() for s in _as_list(meta.get("subcategory"))]
    if "audit" in subcategories and confidence == "LOW":
        return lower_severity(severity)
    return severity


def run(ctx: ScanContext) -> list[Finding]:
    exe = config.tool_executable(NAME)
    if not exe:
        raise ToolFailed("Opengrep is not installed. Run Start-Scanner.bat again to install it.")
    if not config.RULES_DIR.is_dir():
        raise ToolFailed(f"The rules folder is missing: {config.RULES_DIR}")
    output = ctx.out_dir / "opengrep.json"
    rules = config.RULES_DIR.relative_to(config.BASE_DIR)
    args = [
        str(exe), "scan",
        "--config", str(rules),
        "--json", "--output", str(output),
        "--skip-invalid-configs",
        "--taint-intrafile",
        "--disable-nosem",  # code comments must not be able to hide findings from a review
        "--timeout", "10",
        "--max-target-bytes", "2000000",
        "--exclude-minified-files",
        "--project-root", str(ctx.root),
        # Use the default ignore list instead of a .semgrepignore file shipped with the code.
        "--semgrepignore-filename", ".code-security-scanner-ignore",
        "--quiet",
    ]
    for pattern in _EXTRA_EXCLUDES:
        args += ["--exclude", pattern]
    args.append(str(ctx.root))

    proc = run_process(args, cwd=config.BASE_DIR, timeout=config.TOOL_TIMEOUTS[NAME], env=_env())
    if not output.is_file():
        raise ToolFailed(f"Opengrep stopped with exit code {proc.returncode}.\n{tail(proc.stderr)}")
    try:
        data = json.loads(output.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ToolFailed(f"Could not read the Opengrep results: {exc}") from exc
    if proc.returncode not in (0, 1, 3) and not data.get("results"):
        raise ToolFailed(f"Opengrep stopped with exit code {proc.returncode}.\n{tail(proc.stderr)}")

    findings = [_to_finding(result, ctx) for result in data.get("results", [])]
    problems = [err for err in data.get("errors", []) if str(err.get("level", "")).lower() == "error"]
    partial = len(data.get("errors", [])) - len(problems)
    notes = []
    scanned = len(data.get("paths", {}).get("scanned", []))
    if scanned:
        notes.append(f"{scanned:,} files analysed")
    if partial:
        notes.append(f"{partial:,} files could only be partly parsed")
    if problems:
        notes.append(f"{len(problems):,} errors (for example: {str(problems[0].get('message', ''))[:150]})")
    ctx.notes[NAME] = "; ".join(notes)
    return findings


def _to_finding(result: dict, ctx: ScanContext) -> Finding:
    extra = result.get("extra", {})
    meta = extra.get("metadata") or {}
    rule_id = _RULE_PREFIX.sub("", result.get("check_id", "unknown"))
    cwe = taxonomy.primary_cwe(rule_id, taxonomy.cwe_numbers(meta.get("cwe")))
    security = str(meta.get("category", "")).lower() == "security" and rule_id not in _HINT_RULES
    if security and (cwe in _SECRET_CWES or ".secrets." in f".{rule_id}."):
        category = SECRET
    elif security:
        category = SECURITY
    else:
        category = BAD_PRACTICE
    rule_name = taxonomy.humanize(rule_id)
    references = [str(ref) for ref in _as_list(meta.get("references")) if str(ref).startswith("http")]
    fix = taxonomy.advice_for(cwe, security)
    suggested = extra.get("fix")
    severity = "Info" if rule_id in _HINT_RULES else _severity(extra.get("severity", "WARNING"), meta, security)
    return Finding(
        tool=NAME,
        rule_id=rule_id,
        title=taxonomy.title_for(cwe, rule_name) if security else rule_name,
        message=str(extra.get("message", "")).strip(),
        severity=severity,
        category=category,
        file=relative(result.get("path", ""), ctx.root),
        line=int(result.get("start", {}).get("line", 0) or 0),
        end_line=int(result.get("end", {}).get("line", 0) or 0),
        cwe=taxonomy.cwe_label(cwe) if security else "",
        owasp=taxonomy.owasp_2025(cwe, meta.get("owasp")) if security else "",
        confidence=str(meta.get("confidence", "")).title(),
        fix=fix,
        references=references[:5],
        extra={
            "rule_name": rule_name,
            "technology": _as_list(meta.get("technology"))[:5],
            "suggested_code": suggested if isinstance(suggested, str) and category != SECRET else "",
            "rule_category": str(meta.get("category", "")),
        },
    )
