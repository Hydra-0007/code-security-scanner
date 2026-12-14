"""OSV-Scanner: third-party libraries with known vulnerabilities.

The scanner runs in offline mode. It downloads the public vulnerability database for each
package ecosystem it needs (npm, PyPI, Maven, ...) and compares versions on this computer,
so the names of your dependencies are never sent anywhere.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache

from .. import config, taxonomy
from ..files import relative
from ..models import DEPENDENCY, Finding, ToolFailed, ToolSkipped
from . import ScanContext, run_process, tail, tool_version

NAME = "osv-scanner"
LABEL = "OSV-Scanner (vulnerable dependencies)"
_DB_SEVERITY = {"CRITICAL": "Critical", "HIGH": "High", "MODERATE": "Medium", "MEDIUM": "Medium", "LOW": "Low"}


@lru_cache(maxsize=1)
def version() -> str:
    exe = config.tool_executable(NAME)
    return tool_version([str(exe), "--version"]) if exe else ""


def _severity_from_score(score: str | None, vulns: list[dict]) -> str:
    try:
        value = float(score) if score not in (None, "") else None
    except ValueError:
        value = None
    if value is not None:
        if value >= 9.0:
            return "Critical"
        if value >= 7.0:
            return "High"
        if value >= 4.0:
            return "Medium"
        if value > 0:
            return "Low"
    for vuln in vulns:
        label = str((vuln.get("database_specific") or {}).get("severity", "")).upper()
        if label in _DB_SEVERITY:
            return _DB_SEVERITY[label]
    return "Medium"


def _fixed_versions(vulns: list[dict], name: str) -> list[str]:
    fixed = []
    for vuln in vulns:
        for affected in vuln.get("affected", []):
            if str(affected.get("package", {}).get("name", "")).lower() != name.lower():
                continue
            for rng in affected.get("ranges", []):
                if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
                    continue
                fixed.extend(ev["fixed"] for ev in rng.get("events", []) if ev.get("fixed"))
    return list(dict.fromkeys(fixed))


_VERSION_RE = re.compile(r"^v?(\d+(?:\.\d+)*)(.*)$")


def _version_key(version: str) -> tuple:
    """Order versions like 1.2.10 > 1.2.9 and 2.0.0 > 2.0.0-beta.1 (good enough across ecosystems)."""
    match = _VERSION_RE.match(str(version).strip())
    if not match:
        return ((), 0, str(version))
    numbers = tuple(int(part) for part in match.group(1).split("."))
    while len(numbers) > 1 and numbers[-1] == 0:
        numbers = numbers[:-1]
    suffix = match.group(2).lstrip(".-+_")
    return (numbers, 0 if suffix else 1, suffix)


def recommended_upgrade(current: str, fixed_lists: list[list[str]]) -> str:
    """Smallest version that fixes every listed vulnerability, preferring stable releases."""
    current_key = _version_key(current)
    targets = []
    for fixed in fixed_lists:
        newer = [v for v in fixed if _version_key(v) > current_key]
        stable = [v for v in newer if _version_key(v)[1] == 1]
        pool = stable or newer
        if pool:
            targets.append(min(pool, key=_version_key))
    return max(targets, key=_version_key) if targets else ""


def _line_of(ctx: ScanContext, rel_path: str, package: str) -> int:
    try:
        text = (ctx.root / rel_path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 0
    needle = package.lower()
    for number, line in enumerate(text.splitlines(), start=1):
        if needle in line.lower():
            return number
    return 0


def run(ctx: ScanContext) -> list[Finding]:
    exe = config.tool_executable(NAME)
    if not exe:
        raise ToolFailed("OSV-Scanner is not installed. Run Start-Scanner.bat again to install it.")
    output = ctx.out_dir / "osv.json"
    args = [
        str(exe), "scan", "source", "--recursive",
        "--offline", "--download-offline-databases",
        "--allow-no-lockfiles",
        # OSV-Scanner also obeys .gitignore files in parent folders. Uploads are stored under
        # this tool's data folder, which its own .gitignore lists, so ignore rules must be off.
        # Dependency and build folders are still skipped by the --x-exclude options below.
        "--no-ignore",
        "--format", "json", "--output-file", str(output),
        "--verbosity", "error",
    ]
    for name in sorted(config.EXCLUDED_DIRS):
        args += ["--x-exclude", name]
    args.append(str(ctx.root))
    env = {"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(config.OSV_DB_DIR)}
    proc = run_process(args, cwd=ctx.out_dir, timeout=config.TOOL_TIMEOUTS[NAME], env=env)
    if proc.returncode == 128 or (proc.returncode == 0 and not output.is_file()):
        raise ToolSkipped("No dependency files (lock files or manifests) found.")
    if not output.is_file():
        raise ToolFailed(
            "OSV-Scanner could not finish. The first scan of each language needs internet access to "
            f"download its vulnerability database (exit code {proc.returncode}).\n{tail(proc.stderr)}"
        )
    try:
        data = json.loads(output.read_text(encoding="utf-8") or "{}")
    except (OSError, json.JSONDecodeError) as exc:
        raise ToolFailed(f"Could not read the OSV-Scanner results: {exc}") from exc

    findings = []
    package_count = 0
    sources = data.get("results") or []
    for source in sources:
        rel_path = relative(source.get("source", {}).get("path", ""), ctx.root)
        for item in source.get("packages", []):
            package_count += 1
            package = item.get("package", {})
            name, version_text = package.get("name", "?"), package.get("version", "?")
            ecosystem = package.get("ecosystem", "")
            vulns = {v.get("id"): v for v in item.get("vulnerabilities", [])}
            groups = item.get("groups") or [{"ids": [vid], "aliases": v.get("aliases", [])} for vid, v in vulns.items()]
            line = _line_of(ctx, rel_path, name)
            for group in groups:
                ids = [i for i in group.get("ids", []) if i]
                members = [vulns[i] for i in ids if i in vulns]
                aliases = sorted(set(ids) | set(group.get("aliases") or []))
                cves = [a for a in aliases if a.startswith("CVE-")]
                summary = next((m.get("summary") for m in members if m.get("summary")), "") or next(
                    (str(m.get("details", "")).strip().split("\n")[0][:300] for m in members if m.get("details")),
                    "Known vulnerability.",
                )
                fixed = _fixed_versions(members, name)
                vuln_cwes = taxonomy.cwe_numbers(
                    [c for m in members for c in (m.get("database_specific") or {}).get("cwe_ids", [])]
                )
                target = recommended_upgrade(version_text, [fixed])
                fix = (
                    f"Upgrade {name} from {version_text} to {target} or later, then retest."
                    if target
                    else f"No fixed version of {name} is listed yet. Replace the package or apply the "
                         "workaround from the advisory."
                )
                ids_text = ", ".join(cves or ids[:2])
                findings.append(
                    Finding(
                        tool=NAME,
                        rule_id=(cves or ids or ["unknown"])[0],
                        title=f"Vulnerable dependency: {name} {version_text}",
                        message=f"{summary} ({ids_text})",
                        severity=_severity_from_score(group.get("max_severity"), members),
                        category=DEPENDENCY,
                        file=rel_path,
                        line=line,
                        end_line=line,
                        cwe="CWE-1395",
                        owasp=taxonomy.owasp_2025(1395),
                        fix=fix,
                        references=[f"https://osv.dev/vulnerability/{i}" for i in ids[:3]],
                        extra={
                            "rule_name": ids_text,
                            "package": name,
                            "version": version_text,
                            "ecosystem": ecosystem,
                            "ids": aliases,
                            "cvss": group.get("max_severity", ""),
                            "summary": summary,
                            "fixed": fixed[:10],
                            "vuln_cwes": [f"CWE-{c}" for c in vuln_cwes[:3]],
                        },
                    )
                )
    ctx.notes[NAME] = f"{package_count:,} packages checked in {len(sources):,} dependency files"
    if not sources:
        raise ToolSkipped("No dependency files (lock files or manifests) found.")
    # The same vulnerable package is often listed in several dependency files; report it once.
    unique: dict[tuple, Finding] = {}
    for finding in findings:
        extra = finding.extra
        key = (extra["ecosystem"], str(extra["package"]).lower(), extra["version"], finding.rule_id)
        if key in unique:
            other_files = unique[key].extra.setdefault("also_in", [])
            if finding.file != unique[key].file and finding.file not in other_files:
                other_files.append(finding.file)
        else:
            unique[key] = finding
    return list(unique.values())
