"""The local web dashboard (FastAPI). It only listens on 127.0.0.1."""
from __future__ import annotations

import json
import logging
import math
import re
import shutil
import time
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import quote, urlencode

import jinja2
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import config, db, runner, workspace
from .models import CATEGORIES, SEVERITIES
from .report import SEVERITY_COLORS, build_report, report_filename
from .taxonomy import OWASP_2025_NAMES

log = logging.getLogger(__name__)
APP_DIR = Path(__file__).resolve().parent
PAGE_SIZE = 50
DOCX_TYPE = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
STALE_UPLOAD_SECONDS = 24 * 3600

_env = jinja2.Environment(
    loader=jinja2.FileSystemLoader(APP_DIR / "templates"),
    autoescape=True,  # scanned code is shown in pages, so everything must be escaped
)
_env.globals.update(
    app_name=config.APP_NAME,
    app_version=config.APP_VERSION,
    severities=SEVERITIES,
    categories=CATEGORIES,
    severity_colors=SEVERITY_COLORS,
)
templates = Jinja2Templates(env=_env)


def _cleanup_stale_workspaces() -> None:
    active = {
        scan["workspace_path"] for scan in db.list_scans(limit=10_000)
        if scan["status"] in ("queued", "running") and scan["workspace_path"]
    }
    for path in config.WORKSPACES_DIR.glob("*"):
        if str(path) in active or not path.is_dir():
            continue
        if time.time() - path.stat().st_mtime > STALE_UPLOAD_SECONDS:
            workspace.remove_workspace(path)
    for path in config.TOOL_OUTPUT_DIR.glob("*"):
        shutil.rmtree(path, ignore_errors=True)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    db.init()
    db.mark_interrupted_scans()
    _cleanup_stale_workspaces()
    yield


app = FastAPI(title=config.APP_NAME, lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


def _is_cross_site(request: Request) -> bool:
    """True when a request was sent by another website open in the browser."""
    fetch_site = request.headers.get("sec-fetch-site")
    if fetch_site is not None:
        # Current browsers always send this header and web pages cannot change it. A form on
        # our own page is "same-origin" even when the browser sends "Origin: null".
        return fetch_site not in ("same-origin", "none")
    # Older browsers: compare the Origin header with this server's address.
    origin = request.headers.get("origin")
    return origin is not None and origin != f"{request.url.scheme}://{request.headers.get('host', '')}"


@app.middleware("http")
async def security_headers(request: Request, call_next):
    # Block cross-site requests so other websites open in the browser cannot start scans,
    # change findings or delete data through this local server.
    if request.method not in ("GET", "HEAD", "OPTIONS") and _is_cross_site(request):
        return PlainTextResponse("Cross-site request blocked.", status_code=403)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    # "same-origin" (not "no-referrer"): with "no-referrer" browsers send "Origin: null" on
    # form posts. Links to other sites still get no referrer.
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
        "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    )
    response.headers.setdefault("Cache-Control", "no-store")
    return response


# Added last so it runs first: only requests addressed to this computer are answered.
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
app.mount("/static", StaticFiles(directory=APP_DIR / "static"), name="static")


# ---------------------------------------------------------------- helpers

def _clean_name(value, fallback: str) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()[:120]
    return text or fallback[:120] or "Project"


def _redirect_home(error: str) -> RedirectResponse:
    return RedirectResponse("/?" + urlencode({"error": error}), status_code=303)


def _start(name: str, source_type: str, label: str, target: Path, workspace_path: Path | None = None) -> int:
    scan_id = db.create_scan(name, source_type, label, target, workspace_path)
    runner.submit(scan_id)
    return scan_id


def _too_large(request: Request, limit: int) -> bool:
    try:
        return int(request.headers.get("content-length", "0")) > limit + 10 * 1024**2
    except ValueError:
        return False


def _read_meta(ws: Path) -> dict:
    try:
        return json.loads((ws / "meta.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"files": 0, "bytes": 0}


def _get_scan_or_404(scan_id: int) -> dict:
    scan = db.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


# ---------------------------------------------------------------- pages

@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    return templates.TemplateResponse(request, "index.html", {
        "scans": db.list_scans(),
        "tools": runner.tool_versions(),
        "excluded_dirs": json.dumps(sorted(config.EXCLUDED_DIRS)),
        "demo_path": str(config.BASE_DIR / "demo" / "vulnerable-sample"),
        "error": request.query_params.get("error", "")[:300],
    })


@app.get("/scans/{scan_id}", response_class=HTMLResponse)
def scan_page(request: Request, scan_id: int, severity: str = "", category: str = "", tool: str = "",
              status: str = "open", owasp: str = "", q: str = "", page: int = 1):
    scan = _get_scan_or_404(scan_id)
    filters = {
        "severity": severity if severity in SEVERITIES else "",
        "category": category if category in CATEGORIES else "",
        "tool": tool if tool in {t.NAME for t in runner.TOOLS} else "",
        "owasp": owasp if owasp in OWASP_2025_NAMES else "",
        "status": status if status in ("open", "false_positive", "all") else "open",
        "q": q.strip()[:200],
    }
    query = {**filters, "status": "" if filters["status"] == "all" else filters["status"]}
    query["owasp"] = f"{filters['owasp']}:2025" if filters["owasp"] else ""
    total_pages = 1
    findings, total = [], 0
    if scan["status"] == "done":
        page = max(1, page)
        findings, total = db.find_findings(scan_id, query, offset=(page - 1) * PAGE_SIZE, limit=PAGE_SIZE)
        total_pages = max(1, math.ceil(total / PAGE_SIZE))

    def page_url(number: int) -> str:
        params = {k: v for k, v in {**filters, "page": number}.items() if v not in ("", None)}
        return f"/scans/{scan_id}?{urlencode(params)}#findings"

    summary = db.summary(scan_id) if scan["status"] == "done" else None
    owasp_counts = {
        code: sum(n for label, n in (summary or {}).get("owasp", {}).items() if label.startswith(f"{code}:"))
        for code in OWASP_2025_NAMES
    }
    return templates.TemplateResponse(request, "scan.html", {
        "scan": scan,
        "summary": summary,
        "owasp_counts": owasp_counts,
        "findings": findings,
        "total": total,
        "page": page,
        "total_pages": total_pages,
        "page_url": page_url,
        "filters": filters,
        "tool_names": [t.NAME for t in runner.TOOLS],
        "owasp_names": OWASP_2025_NAMES,
        "running": scan["status"] in ("queued", "running"),
    })


# ---------------------------------------------------------------- starting scans

@app.post("/scans/path")
async def scan_local_path(request: Request):
    form = await request.form(max_files=0, max_fields=10)
    raw = str(form.get("path", "")).strip().strip('"').strip("'")
    if not raw:
        return _redirect_home("Enter the full path of the folder you want to scan.")
    try:
        target = Path(raw).expanduser().resolve(strict=True)
    except (OSError, RuntimeError):
        return _redirect_home(f"Folder not found: {raw}")
    if not target.is_dir():
        return _redirect_home(f"This is not a folder: {raw}")
    if target.parent == target:
        return _redirect_home("Choose a project folder, not a whole drive.")
    scan_id = _start(_clean_name(form.get("name"), target.name), "path", str(target), target)
    return RedirectResponse(f"/scans/{scan_id}", status_code=303)


@app.post("/scans/zip")
async def scan_zip(request: Request):
    if _too_large(request, config.MAX_ZIP_BYTES):
        return _redirect_home("The ZIP file is larger than 2 GB. Use the local folder option instead.")
    form = await request.form(max_files=1, max_fields=10)
    upload = form.get("file")
    if not isinstance(upload, UploadFile) or not upload.filename:
        await form.close()
        return _redirect_home("Choose a ZIP file first.")
    _token, ws = workspace.new_workspace()
    try:
        zip_path = ws / "upload.zip"
        size = 0
        with zip_path.open("wb") as out:
            while chunk := await upload.read(1 << 20):
                size += len(chunk)
                if size > config.MAX_ZIP_BYTES:
                    raise workspace.UploadError("The ZIP file is larger than 2 GB.")
                out.write(chunk)
        count = await run_in_threadpool(workspace.extract_zip, zip_path, ws / "src")
        zip_path.unlink(missing_ok=True)
        if count == 0:
            raise workspace.UploadError("The ZIP file has no files to scan.")
    except workspace.UploadError as exc:
        workspace.remove_workspace(ws)
        return _redirect_home(str(exc))
    finally:
        await form.close()
    filename = Path(upload.filename).name
    target = workspace.single_top_folder(ws / "src")
    scan_id = _start(_clean_name(form.get("name"), Path(filename).stem), "zip", filename, target, ws)
    return RedirectResponse(f"/scans/{scan_id}", status_code=303)


@app.post("/api/uploads")
def create_upload():
    token, _ws = workspace.new_workspace()
    return {"upload_id": token}


@app.post("/api/uploads/{token}/files")
async def upload_files(request: Request, token: str):
    try:
        ws = workspace.workspace_for(token)
    except workspace.UploadError as exc:
        return JSONResponse({"error": str(exc)}, status_code=404)
    form = await request.form(max_files=config.UPLOAD_BATCH_MAX_FILES,
                              max_fields=config.UPLOAD_BATCH_MAX_FILES + 10)
    try:
        paths = form.getlist("paths")
        uploads = form.getlist("files")
        if len(paths) != len(uploads):
            raise workspace.UploadError("The upload is incomplete. Please try again.")
        meta = _read_meta(ws)
        for rel_name, upload in zip(paths, uploads):
            if not isinstance(upload, UploadFile):
                continue
            relative = workspace.safe_relative_path(str(rel_name))
            if any(part.lower() in config.EXCLUDED_DIRS for part in relative.parts[:-1]):
                continue
            destination = workspace.target_path(ws / "src", relative)
            await run_in_threadpool(destination.parent.mkdir, parents=True, exist_ok=True)
            written = 0
            with destination.open("wb") as out:
                while chunk := await upload.read(1 << 20):
                    written += len(chunk)
                    if written > config.MAX_SINGLE_FILE_BYTES:
                        raise workspace.UploadError(f"This file is too large to scan: {relative}")
                    out.write(chunk)
            meta["files"] += 1
            meta["bytes"] += written
            if meta["files"] > config.MAX_FILES or meta["bytes"] > config.MAX_EXTRACTED_BYTES:
                raise workspace.UploadError("The folder is too large to upload. Use the local folder option.")
        (ws / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
    except workspace.UploadError as exc:
        workspace.remove_workspace(ws)
        return JSONResponse({"error": str(exc)}, status_code=400)
    finally:
        await form.close()
    return {"saved": meta["files"]}


@app.post("/api/uploads/{token}/finish")
async def finish_upload(request: Request, token: str):
    try:
        ws = workspace.workspace_for(token)
    except workspace.UploadError as exc:
        return JSONResponse({"error": str(exc)}, status_code=404)
    form = await request.form(max_files=0, max_fields=10)
    meta = _read_meta(ws)
    if meta["files"] == 0:
        workspace.remove_workspace(ws)
        return JSONResponse({"error": "No files were uploaded. The folder may only contain skipped "
                                      "folders such as node_modules."}, status_code=400)
    folder = _clean_name(form.get("folder"), "Uploaded folder")
    target = workspace.single_top_folder(ws / "src")
    scan_id = _start(_clean_name(form.get("name"), folder), "folder", folder, target, ws)
    return {"scan_id": scan_id, "url": f"/scans/{scan_id}"}


# ---------------------------------------------------------------- scan actions

@app.get("/api/scans/{scan_id}/status")
def scan_status(scan_id: int):
    scan = _get_scan_or_404(scan_id)
    return {"status": scan["status"], "error": scan["error"], "tool_runs": scan["tool_runs"]}


@app.post("/api/findings/{finding_id}/status")
async def finding_status(request: Request, finding_id: int):
    try:
        body = await request.json()
        result = db.set_finding_status(finding_id, str(body.get("status", "")))
    except (ValueError, AttributeError):
        return JSONResponse({"error": "Invalid request"}, status_code=400)
    if result is None:
        return JSONResponse({"error": "Finding not found"}, status_code=404)
    return result


@app.get("/scans/{scan_id}/report.docx")
async def download_report(scan_id: int):
    scan = _get_scan_or_404(scan_id)
    if scan["status"] != "done":
        raise HTTPException(status_code=409, detail="The scan has not finished yet")
    content = await run_in_threadpool(build_report, scan_id)
    filename = report_filename(scan)
    return Response(
        content,
        media_type=DOCX_TYPE,
        headers={"Content-Disposition": f"attachment; filename=\"{filename}\"; filename*=UTF-8''{quote(filename)}"},
    )


@app.post("/scans/{scan_id}/rescan")
def rescan(scan_id: int):
    scan = _get_scan_or_404(scan_id)
    target = Path(scan["target_path"])
    if scan["source_type"] != "path" or not target.is_dir():
        return _redirect_home("Only folders on this computer can be scanned again. Upload the code again instead.")
    new_id = _start(scan["name"], "path", scan["source_label"], target)
    return RedirectResponse(f"/scans/{new_id}", status_code=303)


@app.post("/scans/{scan_id}/delete")
def delete_scan(scan_id: int):
    scan = _get_scan_or_404(scan_id)
    if scan["status"] in ("queued", "running"):
        return _redirect_home("Wait until the scan has finished before deleting it.")
    if scan["workspace_path"]:
        workspace.remove_workspace(Path(scan["workspace_path"]))
    db.delete_scan(scan_id)
    return RedirectResponse("/", status_code=303)


@app.get("/api/ping")
def ping():
    return {"app": config.APP_ID, "version": config.APP_VERSION}
