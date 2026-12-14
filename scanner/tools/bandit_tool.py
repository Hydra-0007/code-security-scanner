"""Bandit: extra security checks for Python code."""
from __future__ import annotations

import json
import sys
from functools import lru_cache
from importlib import metadata

from .. import config, taxonomy
from ..files import relative
from ..models import BAD_PRACTICE, SECRET, SECURITY, Finding, ToolFailed, ToolSkipped, lower_severity
from . import ScanContext, run_process, tail

NAME = "bandit"
LABEL = "Bandit (Python security)"

_SECRET_TESTS = {"B105", "B106", "B107"}
_QUALITY_TESTS = {"B101", "B110", "B112"}
# B401-B415 only report that a risky module is imported, which is a hint rather than a flaw.
_IMPORT_TESTS = {f"B{n}" for n in range(401, 416)}
# Bandit's CWE for these tests does not describe the risk, so the report's impact text would be
# wrong. For example, it labels exec() and eval() as OS command injection.
_CWE_OVERRIDES = {
    "B102": 95,   # exec(): code injection
    "B201": 489,  # Flask debug=True: active debug code
    "B307": 95,   # eval(): code injection
    "B506": 502,  # yaml.load(): unsafe deserialization
    "B701": 79,   # Jinja2 autoescape=False: cross-site scripting
    **{f"B{n}": 776 for n in range(313, 321)},  # XML parsers: entity expansion ("billion laughs")
}
_SEVERITY = {"HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}


@lru_cache(maxsize=1)
def version() -> str:
    try:
        return metadata.version("bandit")
    except metadata.PackageNotFoundError:
        return ""


def run(ctx: ScanContext) -> list[Finding]:
    if not ctx.has_language("Python"):
        raise ToolSkipped("No Python files in this project.")
    if not version():
        raise ToolFailed("Bandit is not installed. Run Start-Scanner.bat again to install it.")
    output = ctx.out_dir / "bandit.json"
    excluded = [f"*/{name}/*" for name in sorted(config.EXCLUDED_DIRS | config.TEST_DIRS)]
    excluded += ["*/test_*.py", "*_test.py"]
    args = [
        sys.executable, "-m", "bandit",
        "--recursive", str(ctx.root),
        "--format", "json", "--output", str(output),
        "--quiet",
        "--ignore-nosec",  # code comments must not be able to hide findings from a review
        "--exclude", ",".join(excluded),
    ]
    proc = run_process(args, cwd=ctx.out_dir, timeout=config.TOOL_TIMEOUTS[NAME])
    if not output.is_file():
        raise ToolFailed(f"Bandit stopped with exit code {proc.returncode}.\n{tail(proc.stderr)}")
    try:
        data = json.loads(output.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ToolFailed(f"Could not read the Bandit results: {exc}") from exc

    findings = []
    for result in data.get("results", []):
        test_id = result.get("test_id", "")
        cwe = _CWE_OVERRIDES.get(test_id) or (result.get("issue_cwe") or {}).get("id") or None
        severity = _SEVERITY.get(result.get("issue_severity", ""), "Medium")
        confidence = str(result.get("issue_confidence", "")).title()
        if confidence == "Low":
            severity = lower_severity(severity)
        message = str(result.get("issue_text", "")).strip()
        rule_name = taxonomy.humanize(result.get("test_name", test_id))
        title = taxonomy.title_for(cwe, rule_name)
        if test_id in _SECRET_TESTS:
            category = SECRET
            message = message.split(":", 1)[0].rstrip(".") + "."  # drop the password value
        elif test_id in _QUALITY_TESTS:
            category, severity, title = BAD_PRACTICE, "Low", rule_name
        elif test_id in _IMPORT_TESTS:
            category, severity, title = SECURITY, "Info", "Risky module imported"
        else:
            category = SECURITY
        security = category != BAD_PRACTICE
        lines = result.get("line_range") or [result.get("line_number", 0)]
        findings.append(
            Finding(
                tool=NAME,
                rule_id=f"{test_id}.{result.get('test_name', '')}",
                title=title,
                message=message,
                severity=severity,
                category=category,
                file=relative(result.get("filename", ""), ctx.root),
                line=int(result.get("line_number", 0) or 0),
                end_line=int(max(lines) if lines else 0),
                cwe=taxonomy.cwe_label(cwe) if security else "",
                owasp=taxonomy.owasp_2025(cwe) if security else "",
                confidence=confidence,
                fix=taxonomy.advice_for(cwe, security),
                references=[result["more_info"]] if result.get("more_info") else [],
                extra={"rule_name": f"{test_id} {rule_name}"},
            )
        )
    errors = data.get("errors", [])
    if errors:
        ctx.notes[NAME] = f"{len(errors):,} Python files could not be parsed"
    return findings
