"""Lizard: functions that are too complex, too long or take too many parameters."""
from __future__ import annotations

from functools import lru_cache
from importlib import metadata

from .. import files
from ..models import BAD_PRACTICE, Finding, ToolFailed, ToolSkipped
from . import ScanContext

NAME = "lizard"
LABEL = "Lizard (complexity and maintainability)"

CCN_LIMIT = 15
NLOC_LIMIT = 100
PARAM_LIMIT = 7
MAX_FILE_BYTES = 1024**2

_ADVICE = {
    "complexity": "Split the function into smaller functions with one job each, and replace long "
                  "if/else chains with lookup tables or polymorphism. Complex code is harder to test "
                  "and review, so security bugs hide in it more easily.",
    "length": "Break the function into smaller, well-named helper functions so each part can be "
              "read, tested and reviewed on its own.",
    "parameters": "Group related parameters into an object or data class, or split the function so "
                  "each part needs fewer inputs.",
}


@lru_cache(maxsize=1)
def version() -> str:
    try:
        return metadata.version("lizard")
    except metadata.PackageNotFoundError:
        return ""


@lru_cache(maxsize=1)
def _extensions() -> frozenset[str]:
    from lizard_languages import languages

    return frozenset("." + ext.lower() for language in languages() for ext in getattr(language, "ext", []))


def run(ctx: ScanContext) -> list[Finding]:
    try:
        import lizard
    except ImportError as exc:
        raise ToolFailed("Lizard is not installed. Run Start-Scanner.bat again to install it.") from exc
    extensions = _extensions()
    findings: list[Finding] = []
    analysed = failed = 0
    for path in files.iter_files(ctx.root, skip_tests=True):
        name = path.name.lower()
        if path.suffix.lower() not in extensions or name.endswith((".min.js", ".bundle.js")):
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            info = lizard.analyze_file(str(path))
        except Exception:  # lizard can fail on unusual syntax; one bad file must not stop the scan
            failed += 1
            continue
        analysed += 1
        rel_path = files.relative(path, ctx.root)
        for function in info.function_list:
            findings.extend(_check_function(function, rel_path))
    if analysed == 0:
        raise ToolSkipped("No source files in a language that Lizard supports.")
    note = f"{analysed:,} files analysed"
    if failed:
        note += f"; {failed:,} files could not be analysed"
    ctx.notes[NAME] = note
    return findings


def _check_function(function, rel_path: str) -> list[Finding]:
    results = []
    name = function.name
    metrics = {
        "complexity": function.cyclomatic_complexity,
        "nloc": function.nloc,
        "parameters": function.parameter_count,
    }
    common = dict(tool=NAME, category=BAD_PRACTICE, file=rel_path, line=function.start_line,
                  end_line=function.start_line, extra={"function": name, **metrics})
    if function.cyclomatic_complexity > CCN_LIMIT:
        results.append(Finding(
            rule_id="lizard.high-complexity",
            title="High cyclomatic complexity",
            message=f"Function '{name}' has a cyclomatic complexity of {function.cyclomatic_complexity} "
                    f"(recommended limit: {CCN_LIMIT}).",
            severity="Medium" if function.cyclomatic_complexity > 2 * CCN_LIMIT else "Low",
            fix=_ADVICE["complexity"], **common,
        ))
    if function.nloc > NLOC_LIMIT:
        results.append(Finding(
            rule_id="lizard.long-function",
            title="Very long function",
            message=f"Function '{name}' has {function.nloc} lines of code (recommended limit: {NLOC_LIMIT}).",
            severity="Medium" if function.nloc > 2 * NLOC_LIMIT else "Low",
            fix=_ADVICE["length"], **common,
        ))
    if function.parameter_count > PARAM_LIMIT:
        results.append(Finding(
            rule_id="lizard.too-many-parameters",
            title="Too many parameters",
            message=f"Function '{name}' takes {function.parameter_count} parameters "
                    f"(recommended limit: {PARAM_LIMIT}).",
            severity="Low",
            fix=_ADVICE["parameters"], **common,
        ))
    for finding in results:
        finding.extra = {**finding.extra, "rule_name": finding.title}
    return results
