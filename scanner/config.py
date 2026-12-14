"""Paths, limits and other settings shared by the whole application."""
from __future__ import annotations

import os
import shutil
from pathlib import Path

APP_NAME = "Code Security Scanner"
APP_VERSION = "1.0.0"
# Returned by /api/ping so a second start can detect an instance that is already running.
APP_ID = "code-security-scanner"

IS_WINDOWS = os.name == "nt"

BASE_DIR = Path(__file__).resolve().parent.parent
TOOLS_DIR = Path(os.environ.get("CSS_TOOLS_DIR") or BASE_DIR / "tools")
DATA_DIR = Path(os.environ.get("CSS_DATA_DIR") or BASE_DIR / "data")
RULES_DIR = BASE_DIR / "rules" / "opengrep"
DB_PATH = DATA_DIR / "scanner.db"
WORKSPACES_DIR = DATA_DIR / "workspaces"
TOOL_OUTPUT_DIR = DATA_DIR / "tool-output"
OSV_DB_DIR = DATA_DIR / "osv-db"

# The dashboard only listens on the loopback interface, so other devices cannot reach it.
HOST = "127.0.0.1"
DEFAULT_PORT = 8000
PORT_ATTEMPTS = 20

# Upload limits. They protect the laptop's disk from oversized or malicious archives.
MAX_ZIP_BYTES = 2 * 1024**3
MAX_EXTRACTED_BYTES = 4 * 1024**3
MAX_FILES = 200_000
MAX_SINGLE_FILE_BYTES = 200 * 1024**2
UPLOAD_BATCH_MAX_FILES = 1_000

# Folders that hold third-party, generated or tool data rather than the project's own code.
EXCLUDED_DIRS = frozenset(
    {
        ".git", ".hg", ".svn", ".bzr",
        "node_modules", "bower_components", "jspm_packages", "vendor",
        ".venv", "venv", "site-packages", "__pycache__", ".tox", ".nox", ".eggs",
        ".mypy_cache", ".pytest_cache", ".ruff_cache",
        ".idea", ".vs",
        "dist", "build", "target", "obj", "out",
        ".next", ".nuxt", ".svelte-kit", ".angular", ".gradle", ".terraform",
        "coverage", ".nyc_output",
    }
)

# Test code is skipped by the code scanners. Secret scanning still covers tests, but only
# high-confidence secrets are reported there, because tests are full of dummy passwords.
TEST_DIRS = frozenset({"test", "tests", "__tests__", "__mocks__", "spec", "specs", "e2e", "cypress",
                       "testdata", "test-data", "fixtures"})
TEST_FILE_GLOBS = ("*.spec.*", "*.test.*", "*_test.*", "test_*.py", "*_spec.rb", "*Test.java", "*Tests.java",
                   "*Test.kt", "*Tests.cs", "*Test.cs")

# Maximum run time of each scanner, in seconds.
TOOL_TIMEOUTS = {
    "opengrep": 60 * 60,
    "bandit": 30 * 60,
    "betterleaks": 30 * 60,
    "osv-scanner": 30 * 60,
    "lizard": 30 * 60,
}


def tool_executable(name: str) -> Path | None:
    """Return the path of a downloaded scanner binary, or None when it is missing."""
    exe = name + (".exe" if IS_WINDOWS else "")
    local = TOOLS_DIR / name / exe
    if local.is_file():
        return local
    found = shutil.which(name)
    return Path(found) if found else None


def ensure_dirs() -> None:
    for path in (DATA_DIR, WORKSPACES_DIR, TOOL_OUTPUT_DIR, OSV_DB_DIR, DATA_DIR / "mpl"):
        path.mkdir(parents=True, exist_ok=True)
    # Matplotlib (used for report charts) needs a writable config folder.
    os.environ.setdefault("MPLCONFIGDIR", str(DATA_DIR / "mpl"))
