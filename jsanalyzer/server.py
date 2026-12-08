"""Local web server for JS Analyzer."""
from __future__ import annotations

import json
import mimetypes
import urllib.parse
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .fetcher import collect_from_url, parse_har, parse_source_map
from .models import SourceDocument
from .scanner import scan_documents

ROOT = Path(__file__).resolve().parent.parent
STATIC_DIR = ROOT / "static"
MAX_BODY = 60 * 1024 * 1024


def _send_cors_headers(handler: BaseHTTPRequestHandler) -> None:
    # The hosted (GitHub Pages) UI calls this API cross-origin. Local use is
    # same-origin, where these headers are simply ignored.
    handler.send_header("Access-Control-Allow-Origin", "*")
    handler.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
    handler.send_header("Access-Control-Allow-Headers", "Content-Type, Accept")
    handler.send_header("Access-Control-Max-Age", "86400")


def _json_response(handler: BaseHTTPRequestHandler, status: int, payload: dict) -> None:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    _send_cors_headers(handler)
    handler.end_headers()
    handler.wfile.write(body)


def _safe_static_path(url_path: str) -> Path | None:
    relative = urllib.parse.urlparse(url_path).path.lstrip("/")
    if relative.startswith("static/"):
        relative = relative[len("static/"):]
    if not relative or relative.endswith("/"):
        relative = "index.html"
    candidate = (STATIC_DIR / relative).resolve()
    try:
        candidate.relative_to(STATIC_DIR.resolve())
    except ValueError:
        return None
    return candidate if candidate.is_file() else None


class AnalyzerHandler(BaseHTTPRequestHandler):
    server_version = "JSAnalyzer/1.0"

    def log_message(self, fmt: str, *args) -> None:  # keep console readable
        print(f"[{self.address_string()}] {fmt % args}")

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/api/health":
            _json_response(self, HTTPStatus.OK, {"ok": True, "tool": "JS Analyzer"})
            return
        if self.path in {"/", "/index.html"}:
            self._serve_static("index.html")
            return
        if urllib.parse.urlparse(self.path).path == "/favicon.ico":
            self.send_response(HTTPStatus.NO_CONTENT)
            self.end_headers()
            return
        self._serve_static(self.path)

    def _serve_static(self, url_path: str) -> None:
        path = _safe_static_path(url_path)
        if path is None:
            self.send_error(HTTPStatus.NOT_FOUND, "Not found")
            return
        data = path.read_bytes()
        content_type = mimetypes.guess_type(str(path))[0] or "application/octet-stream"
        if content_type.startswith("text/") or content_type in {"application/javascript", "application/json"}:
            content_type += "; charset=utf-8"
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/scan":
            self.send_error(HTTPStatus.NOT_FOUND, "Not found")
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > MAX_BODY:
                _json_response(self, HTTPStatus.BAD_REQUEST, {"error": "Invalid or oversized request body"})
                return
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("JSON body must be an object")
            report = run_scan(payload)
            _json_response(self, HTTPStatus.OK, {"ok": True, "report": report.to_dict()})
        except Exception as exc:
            _json_response(self, HTTPStatus.BAD_REQUEST, {"error": f"{type(exc).__name__}: {exc}"})

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(HTTPStatus.NO_CONTENT)
        self.send_header("Allow", "GET, POST, OPTIONS")
        _send_cors_headers(self)
        self.end_headers()


def run_scan(payload: dict):
    project = str(payload.get("project") or "scan")[:120]
    urls = payload.get("urls") or []
    files = payload.get("files") or []
    options = payload.get("options") or {}
    if not isinstance(urls, list) or not isinstance(files, list):
        raise ValueError("urls and files must be arrays")

    docs: list[SourceDocument] = []
    errors: list[str] = []

    for item in files:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "uploaded-file")
        content = item.get("content")
        if not isinstance(content, str) or not content:
            continue
        suffix = Path(name).suffix.lower()
        if suffix == ".har":
            har_docs, har_errors = parse_har(content)
            docs.extend(har_docs)
            errors.extend(f"{name}: {e}" for e in har_errors)
        elif suffix == ".map":
            docs.extend(parse_source_map(content, name))
        else:
            docs.append(SourceDocument(source=name, text=content, kind="file"))

    for url in urls:
        if not isinstance(url, str) or not url.strip():
            continue
        url_docs, url_errors = collect_from_url(url.strip(), options)
        docs.extend(url_docs)
        errors.extend(url_errors)

    if not docs and not errors:
        raise ValueError("No scan targets supplied")

    return scan_documents(docs, project=project, errors=errors)


def run_server(host: str = "127.0.0.1", port: int = 8787, open_browser: bool = True) -> None:
    httpd = ThreadingHTTPServer((host, port), AnalyzerHandler)
    url = f"http://{host}:{port}/"
    print("JS Analyzer — static crypto recon")
    print(f"Listening on {url}")
    print("Local only. Press Ctrl+C to stop.")
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping.")
    finally:
        httpd.server_close()
