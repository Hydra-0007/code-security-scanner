"""Starts the dashboard on 127.0.0.1 and opens the browser."""
from __future__ import annotations

import json
import logging
import socket
import threading
import time
import urllib.request
import webbrowser

from . import config


def _port_is_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((config.HOST, port))
        except OSError:
            return False
    return True


def _running_instance(port: int) -> bool:
    """True when this tool is already running on the port (for example, started twice)."""
    try:
        with urllib.request.urlopen(f"http://{config.HOST}:{port}/api/ping", timeout=1.5) as response:
            return json.loads(response.read().decode("utf-8")).get("app") == config.APP_ID
    except (OSError, ValueError):
        return False


def _open_when_ready(url: str, port: int) -> None:
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((config.HOST, port), timeout=1):
                break
        except OSError:
            time.sleep(0.3)
    webbrowser.open(url)


def serve(port: int = config.DEFAULT_PORT, open_browser: bool = True) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    for candidate in range(port, port + config.PORT_ATTEMPTS):
        if _port_is_free(candidate):
            port = candidate
            break
        if _running_instance(candidate):
            url = f"http://{config.HOST}:{candidate}/"
            print(f"The dashboard is already running at {url}")
            if open_browser:
                webbrowser.open(url)
            return 0
    else:
        print(f"No free port found between {port} and {port + config.PORT_ATTEMPTS - 1}.")
        return 1

    import uvicorn

    from .web import app

    url = f"http://{config.HOST}:{port}/"
    print(f"\n  Dashboard: {url}\n  Only this computer can open it. Press Ctrl+C or close this window to stop.\n")
    if open_browser:
        threading.Thread(target=_open_when_ready, args=(url, port), daemon=True).start()
    uvicorn.run(app, host=config.HOST, port=port, log_level="warning", access_log=False)
    return 0
