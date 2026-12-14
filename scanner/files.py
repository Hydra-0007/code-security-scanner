"""Walking project folders, detecting languages and reading code snippets."""
from __future__ import annotations

import fnmatch
import os
from collections import Counter
from functools import lru_cache
from pathlib import Path

from . import config

EXTENSION_LANGUAGES = {
    ".py": "Python", ".pyw": "Python", ".ipynb": "Python",
    ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".jsx": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript", ".mts": "TypeScript", ".cts": "TypeScript",
    ".vue": "Vue", ".svelte": "Svelte",
    ".java": "Java", ".jsp": "Java", ".kt": "Kotlin", ".kts": "Kotlin", ".scala": "Scala",
    ".groovy": "Groovy", ".gradle": "Groovy",
    ".php": "PHP", ".phtml": "PHP",
    ".rb": "Ruby", ".erb": "Ruby",
    ".go": "Go",
    ".cs": "C#", ".cshtml": "C#", ".razor": "C#", ".vb": "Visual Basic",
    ".c": "C", ".h": "C", ".cpp": "C++", ".cc": "C++", ".cxx": "C++", ".hpp": "C++", ".hh": "C++",
    ".m": "Objective-C", ".mm": "Objective-C",
    ".rs": "Rust", ".swift": "Swift", ".dart": "Dart", ".lua": "Lua",
    ".ex": "Elixir", ".exs": "Elixir", ".erl": "Erlang",
    ".clj": "Clojure", ".cljs": "Clojure", ".cljc": "Clojure",
    ".ml": "OCaml", ".mli": "OCaml", ".fs": "F#", ".fsx": "F#",
    ".sol": "Solidity", ".cls": "Apex", ".trigger": "Apex",
    ".r": "R", ".pl": "Perl", ".pm": "Perl",
    ".sh": "Shell", ".bash": "Shell", ".zsh": "Shell", ".ps1": "PowerShell", ".bat": "Batch",
    ".sql": "SQL",
    ".tf": "Terraform", ".hcl": "Terraform",
    ".yaml": "YAML", ".yml": "YAML", ".json": "JSON", ".xml": "XML",
    ".html": "HTML", ".htm": "HTML",
}
SPECIAL_FILENAMES = {"dockerfile": "Dockerfile", "containerfile": "Dockerfile", "makefile": "Makefile"}

MAX_SNIPPET_FILE_BYTES = 5 * 1024**2
MAX_LINE_CHARS = 300


def language_of(path: Path) -> str | None:
    name = path.name.lower()
    if name in SPECIAL_FILENAMES:
        return SPECIAL_FILENAMES[name]
    if name.startswith("dockerfile") or name.endswith(".dockerfile"):
        return "Dockerfile"
    return EXTENSION_LANGUAGES.get(path.suffix.lower())


def is_excluded_dir(name: str, skip_tests: bool = False) -> bool:
    lowered = name.lower()
    return lowered in config.EXCLUDED_DIRS or (skip_tests and lowered in config.TEST_DIRS)


def is_test_file(name: str) -> bool:
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in config.TEST_FILE_GLOBS)


def is_test_path(rel_path: str) -> bool:
    """True for files in test folders or with test-style names such as app.spec.ts."""
    parts = rel_path.replace("\\", "/").split("/")
    return any(part.lower() in config.TEST_DIRS for part in parts[:-1]) or is_test_file(parts[-1])


def iter_files(root: Path, skip_tests: bool = False):
    """Yield project files, skipping dependency, build and (optionally) test folders and files."""
    for current, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if not is_excluded_dir(d, skip_tests))
        for name in sorted(files):
            path = Path(current) / name
            if path.is_symlink() or (skip_tests and is_test_file(name)):
                continue
            yield path


def inventory(root: Path) -> dict:
    """Count files, lines and languages so the report can describe what was scanned."""
    languages: Counter[str] = Counter()
    line_counts: Counter[str] = Counter()
    total_files = 0
    for path in iter_files(root):
        total_files += 1
        language = language_of(path)
        if not language:
            continue
        languages[language] += 1
        try:
            if path.stat().st_size <= MAX_SNIPPET_FILE_BYTES:
                with path.open("rb") as handle:
                    line_counts[language] += sum(chunk.count(b"\n") for chunk in iter(lambda: handle.read(1 << 20), b""))
        except OSError:
            continue
    return {
        "file_count": total_files,
        "code_files": sum(languages.values()),
        "line_count": sum(line_counts.values()),
        "languages": {
            lang: {"files": count, "lines": line_counts[lang]} for lang, count in languages.most_common()
        },
    }


def relative(path: str | Path, root: Path) -> str:
    """Return a forward-slash path relative to the scanned folder."""
    candidate = Path(path)
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        rel = os.path.relpath(candidate, root)
    except ValueError:  # different drive on Windows
        return Path(path).as_posix()
    rel = rel.replace("\\", "/")
    return rel[2:] if rel.startswith("./") else rel


@lru_cache(maxsize=256)
def _read_lines(path: str) -> tuple[str, ...]:
    try:
        file = Path(path)
        if file.stat().st_size > MAX_SNIPPET_FILE_BYTES:
            return ()
        text = file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ()
    return tuple(text.splitlines())


def clear_cache() -> None:
    _read_lines.cache_clear()


def snippet(root: Path, rel_path: str, line: int, end_line: int = 0, context: int = 2, max_lines: int = 14):
    """Return (first_line_number, text) for the code around a finding."""
    if not rel_path or line <= 0:
        return 0, ""
    lines = _read_lines(str(root / rel_path))
    if not lines:
        return 0, ""
    end_line = max(end_line or line, line)
    start = max(1, line - context)
    stop = min(len(lines), end_line + context, start + max_lines - 1)
    chosen = [_clip(lines[i - 1]) for i in range(start, stop + 1)]
    return start, "\n".join(chosen)


def raw_lines(root: Path, rel_path: str, start: int, end: int) -> list[str]:
    """Return lines exactly as they are in the file (no tab expansion or clipping)."""
    lines = _read_lines(str(root / rel_path))
    return [lines[i - 1] for i in range(max(1, start), min(len(lines), end) + 1)]


def clip(text: str) -> str:
    return _clip(text)


def _clip(text: str) -> str:
    text = text.replace("\t", "    ")
    return text if len(text) <= MAX_LINE_CHARS else text[:MAX_LINE_CHARS] + " ..."
