"""Betterleaks: hardcoded passwords, API keys and tokens."""
from __future__ import annotations

import json
import re
from functools import lru_cache

from .. import config, taxonomy
from ..files import is_test_path, relative
from ..models import SECRET, Finding, ToolFailed
from . import ScanContext, run_process, tail, tool_version

NAME = "betterleaks"
LABEL = "Betterleaks (hardcoded secrets)"
_CONFIDENCE_SEVERITY = {"high": "High", "medium": "High", "low": "Medium"}
# Words like "password" appear all over translation files and documentation, so weak matches
# there are almost always labels rather than secrets.
_TEXT_FOLDERS = {"i18n", "l10n", "locale", "locales", "lang", "langs", "translations", "translation"}
_TEXT_SUFFIXES = (".md", ".markdown", ".txt", ".rst", ".adoc", ".po", ".pot", ".xlf", ".xliff")


def _is_text_location(rel_path: str) -> bool:
    parts = rel_path.lower().split("/")
    return any(part in _TEXT_FOLDERS for part in parts[:-1]) or parts[-1].endswith(_TEXT_SUFFIXES)


@lru_cache(maxsize=1)
def version() -> str:
    exe = config.tool_executable(NAME)
    return tool_version([str(exe), "version"]) if exe else ""


def _config_file(ctx: ScanContext):
    """Extend the default rules and skip third-party and generated folders."""
    names = "|".join(re.escape(name) for name in sorted(config.EXCLUDED_DIRS))
    path = ctx.out_dir / "betterleaks.toml"
    path.write_text(
        "[extend]\nuseDefault = true\n\n"
        "[[allowlists]]\n"
        'description = "Third-party and generated folders"\n'
        f"paths = ['''(?:^|[\\\\/])(?:{names})(?:[\\\\/]|$)''']\n",
        encoding="utf-8",
    )
    return path


def run(ctx: ScanContext) -> list[Finding]:
    exe = config.tool_executable(NAME)
    if not exe:
        raise ToolFailed("Betterleaks is not installed. Run Start-Scanner.bat again to install it.")
    output = ctx.out_dir / "betterleaks.json"
    args = [
        str(exe), "dir", str(ctx.root),
        "--config", str(_config_file(ctx)),
        "--report-format", "json", "--report-path", str(output),
        "--redact",  # never store the secret values themselves
        "--no-banner", "--no-color",
        "--exit-code", "0",
        "--max-target-megabytes", "10",
        "--log-level", "error",
    ]
    # Running from the output folder means ignore files inside the scanned code are not used.
    proc = run_process(args, cwd=ctx.out_dir, timeout=config.TOOL_TIMEOUTS[NAME])
    if not output.is_file():
        raise ToolFailed(f"Betterleaks stopped with exit code {proc.returncode}.\n{tail(proc.stderr)}")
    try:
        data = json.loads(output.read_text(encoding="utf-8") or "[]")
    except (OSError, json.JSONDecodeError) as exc:
        raise ToolFailed(f"Could not read the Betterleaks results: {exc}") from exc

    findings = []
    skipped = 0
    for leak in data or []:
        attributes = leak.get("Attributes") or {}
        confidence = str(attributes.get("confidence", "")).lower()
        rule = str(leak.get("RuleID", "secret"))
        rel_path = relative(leak.get("File", ""), ctx.root)
        weak = confidence not in ("high", "")
        if weak and (is_test_path(rel_path) or _is_text_location(rel_path)):
            skipped += 1  # dummy passwords in tests and "password" labels in translations
            continue
        findings.append(
            Finding(
                tool=NAME,
                rule_id=rule,
                title=taxonomy.CWE_TITLES[798],
                message=str(leak.get("Description", "Possible secret found.")).strip(),
                severity=_CONFIDENCE_SEVERITY.get(confidence, "High"),
                category=SECRET,
                file=rel_path,
                line=int(leak.get("StartLine", 0) or 0),
                end_line=int(leak.get("EndLine", 0) or 0),
                cwe="CWE-798",
                owasp=taxonomy.owasp_2025(798),
                confidence=confidence.title(),
                fix=taxonomy.advice_for(798),
                extra={
                    "rule_name": taxonomy.humanize(rule),
                    "match": str(leak.get("Match", "")),
                    "start_column": int(leak.get("StartColumn", 0) or 0),
                    "end_column": int(leak.get("EndColumn", 0) or 0),
                },
            )
        )
    if skipped:
        ctx.notes[NAME] = (f"{skipped:,} weak matches in test files, translations or documentation "
                           "were left out")
    return findings
