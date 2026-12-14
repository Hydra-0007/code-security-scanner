"""Command line entry point.

    python -m scanner              start the dashboard (same as "serve")
    python -m scanner check        check that every scanner is installed
    python -m scanner scan FOLDER  scan a folder without the dashboard
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import config


def _check() -> int:
    from . import runner

    print(f"{config.APP_NAME} {config.APP_VERSION}")
    ok = True
    for info in runner.tool_versions().values():
        version = info["version"]
        print(f"  {info['label']:<52} {version or 'MISSING'}")
        ok = ok and bool(version)
    rules = sum(1 for _ in config.RULES_DIR.rglob("*.yaml")) if config.RULES_DIR.is_dir() else 0
    print(f"  {'Opengrep rule files':<52} {rules or 'MISSING'}")
    ok = ok and rules > 0
    try:
        import docx  # noqa: F401
        import matplotlib  # noqa: F401
    except ImportError as exc:
        print(f"  Report libraries MISSING: {exc}")
        ok = False
    print("All components are ready." if ok else "Some components are missing.")
    return 0 if ok else 1


def _scan(path: str, name: str | None, report: str | None) -> int:
    from . import db, runner

    target = Path(path).expanduser().resolve()
    if not target.is_dir():
        print(f"Not a folder: {target}", file=sys.stderr)
        return 2
    db.init()
    scan_id = db.create_scan(name or target.name, "path", str(target), target)
    print(f"Scanning {target} (scan #{scan_id}) ...")
    runner.run_scan(scan_id)
    scan = db.get_scan(scan_id)
    for run in scan["tool_runs"].values():
        detail = f" - {run['message']}" if run["message"] else ""
        print(f"  {run['label']:<52} {run['status']:<8} {run['findings']:>5} findings{detail}")
    summary = db.summary(scan_id)
    print("Findings by severity: " + ", ".join(f"{k} {v}" for k, v in summary["severity"].items()))
    if scan["error"]:
        print(f"Note: {scan['error']}")
    if report:
        from .report import build_report

        Path(report).write_bytes(build_report(scan_id))
        print(f"Report written to {Path(report).resolve()}")
    return 0 if scan["status"] == "done" else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m scanner", description=config.APP_NAME)
    sub = parser.add_subparsers(dest="command")
    serve = sub.add_parser("serve", help="start the dashboard (default)")
    serve.add_argument("--port", type=int, default=config.DEFAULT_PORT)
    serve.add_argument("--no-browser", action="store_true", help="do not open the web browser")
    scan = sub.add_parser("scan", help="scan a folder from the command line")
    scan.add_argument("path")
    scan.add_argument("--name", help="project name shown in the report")
    scan.add_argument("--report", help="also write a DOCX report to this file")
    sub.add_parser("check", help="check that every scanner is installed")
    args = parser.parse_args(argv)

    config.ensure_dirs()
    if args.command == "check":
        return _check()
    if args.command == "scan":
        return _scan(args.path, args.name, args.report)
    from .server import serve as run_server

    return run_server(port=getattr(args, "port", config.DEFAULT_PORT),
                      open_browser=not getattr(args, "no_browser", False))


if __name__ == "__main__":
    sys.exit(main())
