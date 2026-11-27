"""SecDeck Native Desktop Application launcher (Linux GTK3/WebKit2 & Windows Edge WebView2).

Runs the FastAPI hub strictly on a local loopback port (127.0.0.1) in a daemon thread
and opens a native desktop window (no browser tabs, no terminal server to manage).
"""

from __future__ import annotations

import os
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path

import uvicorn

from secdeck.app import app

BASE_DIR = Path(__file__).resolve().parent.parent
ICON_PATH = BASE_DIR / "web" / "icon.svg"


def _find_free_port(preferred: int = 8088) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        if s.connect_ex(("127.0.0.1", preferred)) != 0:
            return preferred
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_ready(port: int, timeout: float = 6.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.08)
    return False


def _run_gtk_webkit(url: str) -> bool:
    """Native lightweight Linux desktop window using system GTK3 + WebKit2."""
    try:
        import gi  # type: ignore

        gi.require_version("Gdk", "3.0")
        gi.require_version("Gtk", "3.0")
        gi.require_version("WebKit2", "4.1")
        from gi.repository import Gdk, Gtk, WebKit2  # type: ignore
    except Exception as exc:
        print(f"[SecDeck] GTK3/WebKit2 недоступен: {exc}", file=sys.stderr)
        return False

    try:
        win = Gtk.Window(title="SecDeck — Cybersecurity & AppSec Hub")
        win.set_default_size(1340, 860)
        win.set_position(Gtk.WindowPosition.CENTER)
        if ICON_PATH.exists():
            try:
                win.set_icon_from_file(str(ICON_PATH))
            except Exception:
                pass

        # Dark native background before first paint
        rgba = Gdk.RGBA()
        rgba.parse("#070a10")
        win.override_background_color(Gtk.StateFlags.NORMAL, rgba)

        wv = WebKit2.WebView()
        wv.set_background_color(rgba)
        settings = wv.get_settings()
        settings.set_enable_developer_extras(False)
        wv.load_uri(url)

        win.add(wv)
        win.connect("destroy", Gtk.main_quit)
        win.show_all()
        Gtk.main()
        return True
    except Exception as exc:
        print(f"[SecDeck] Ошибка запуска окна GTK3/WebKit2: {exc}", file=sys.stderr)
        return False


def _run_pywebview(url: str) -> bool:
    """Cross-platform native desktop window (Edge WebView2 on Windows, Cocoa on macOS)."""
    try:
        import webview  # type: ignore

        webview.create_window(
            title="SecDeck — Cybersecurity & AppSec Hub",
            url=url,
            width=1340,
            height=860,
            min_size=(960, 620),
            background_color="#070a10",
        )
        webview.start(debug=False)
        return True
    except Exception:
        return False


def main() -> int:
    port = _find_free_port(int(os.getenv("SECDECK_PORT", "8088")))
    url = f"http://127.0.0.1:{port}"

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)

    t = threading.Thread(target=server.run, daemon=True)
    t.start()

    if not _wait_ready(port):
        print("[SecDeck] Не удалось запустить локальный сервер.", file=sys.stderr)
        return 1

    try:
        if "--web" in sys.argv:
            raise RuntimeError("browser mode requested")

        opened = False
        if sys.platform.startswith("linux"):
            opened = _run_gtk_webkit(url) or _run_pywebview(url)
        else:
            opened = _run_pywebview(url)

        if not opened:
            print(f"[SecDeck] Открываю в браузере: {url}")
            webbrowser.open(url)
            while t.is_alive():
                time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.should_exit = True
        t.join(timeout=2.0)

    return 0


if __name__ == "__main__":
    sys.exit(main())
