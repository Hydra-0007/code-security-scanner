"""Safe handling of uploaded code: ZIP extraction and folder uploads."""
from __future__ import annotations

import re
import secrets
import shutil
import stat
import zipfile
from pathlib import Path, PurePosixPath

from . import config

_TOKEN_RE = re.compile(r"^[0-9a-f]{32}$")
_WINDOWS_RESERVED = {
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
}


class UploadError(ValueError):
    """The upload is unsafe or too large. The message is shown to the user."""


def new_workspace() -> tuple[str, Path]:
    token = secrets.token_hex(16)
    path = config.WORKSPACES_DIR / token
    (path / "src").mkdir(parents=True)
    return token, path


def workspace_for(token: str) -> Path:
    if not _TOKEN_RE.fullmatch(token or ""):
        raise UploadError("Unknown upload.")
    path = config.WORKSPACES_DIR / token
    if not path.is_dir():
        raise UploadError("This upload no longer exists. Please start again.")
    return path


def remove_workspace(path: Path) -> None:
    root = config.WORKSPACES_DIR.resolve()
    target = path.resolve()
    if target.parent == root and target.is_dir():
        shutil.rmtree(target, onexc=_make_writable_and_retry)


def _make_writable_and_retry(func, path, _exc):
    # Windows refuses to delete read-only files (common in extracted .git folders).
    Path(path).chmod(stat.S_IWRITE)
    func(path)


def safe_relative_path(name: str) -> PurePosixPath:
    """Validate a relative path coming from a ZIP entry or the browser's folder upload."""
    cleaned = (name or "").replace("\\", "/").strip()
    if not cleaned or "\x00" in cleaned:
        raise UploadError("A file in the upload has an empty or invalid name.")
    if cleaned.startswith("/") or re.match(r"^[A-Za-z]:", cleaned):
        raise UploadError(f"Absolute paths are not allowed in uploads: {name}")
    parts = [p for p in cleaned.split("/") if p not in ("", ".")]
    if not parts:
        raise UploadError("A file in the upload has an empty or invalid name.")
    for part in parts:
        if part == "..":
            raise UploadError(f"The upload tries to write outside its folder: {name}")
        if config.IS_WINDOWS:
            base = part.split(".")[0].lower()
            if base in _WINDOWS_RESERVED or part.endswith((" ", ".")) or re.search(r'[<>:"|?*]', part):
                raise UploadError(f"This file name is not allowed on Windows: {name}")
    return PurePosixPath(*parts)


def target_path(base: Path, relative: PurePosixPath) -> Path:
    destination = (base / Path(*relative.parts)).resolve()
    if not destination.is_relative_to(base.resolve()):
        raise UploadError(f"The upload tries to write outside its folder: {relative}")
    return destination


def extract_zip(zip_file: Path, destination: Path) -> int:
    """Extract a ZIP archive with checks against path tricks and archive bombs."""
    try:
        archive = zipfile.ZipFile(zip_file)
    except zipfile.BadZipFile as exc:
        raise UploadError("The file is not a valid ZIP archive.") from exc
    with archive:
        entries = [info for info in archive.infolist() if not info.is_dir()]
        if len(entries) > config.MAX_FILES:
            raise UploadError(f"The ZIP has more than {config.MAX_FILES:,} files.")
        declared = sum(info.file_size for info in entries)
        if declared > config.MAX_EXTRACTED_BYTES:
            raise UploadError("The ZIP content is too large to scan (limit 4 GB after extraction).")
        written_total = 0
        count = 0
        for info in entries:
            if info.flag_bits & 0x1:
                raise UploadError("Password-protected ZIP files are not supported.")
            if stat.S_ISLNK(info.external_attr >> 16):
                continue  # skip symbolic links
            relative = safe_relative_path(info.filename)
            if any(part.lower() in config.EXCLUDED_DIRS for part in relative.parts[:-1]):
                continue
            out_path = target_path(destination, relative)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            written = 0
            with archive.open(info) as source, out_path.open("wb") as target:
                while chunk := source.read(1 << 20):
                    written += len(chunk)
                    written_total += len(chunk)
                    if written > max(info.file_size, 0) + (1 << 20) or written_total > config.MAX_EXTRACTED_BYTES:
                        raise UploadError("The ZIP content is larger than it claims. Extraction stopped.")
                    target.write(chunk)
            count += 1
    return count


def single_top_folder(path: Path) -> Path:
    """If everything sits inside one folder (common for ZIPs), scan that folder directly."""
    current = path
    for _ in range(3):
        children = [child for child in current.iterdir() if child.name != "__MACOSX"]
        if len(children) == 1 and children[0].is_dir():
            current = children[0]
        else:
            break
    return current
