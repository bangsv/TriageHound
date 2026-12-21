from __future__ import annotations

import hashlib
import json
import mimetypes
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from . import APP_NAME, __version__
from .iocs import ensure_ioc_index

STATIC_DIR = Path(__file__).parent / "static"


class CaseRequestHandler(BaseHTTPRequestHandler):
    case_dir: Path = Path(".")
    source_dir: Path = Path(".")
    allowed_sources: set[str] = set()
    graph_payload: bytes | None = None
    server_version = f"{APP_NAME}/{__version__}"

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003 - stdlib signature
        # Keep the console quiet; the UI is the primary interface.
        return

    def _send(self, code: int, body: bytes, content_type: str, *, cache: bool = False) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "public, max-age=3600" if cache else "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, data: object) -> None:
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self._send(200, body, "application/json; charset=utf-8")

    def _source(self, query: str) -> None:
        params = parse_qs(query)
        rel = (params.get("path") or [""])[0].strip().replace("\\", "/")
        mode = (params.get("mode") or ["text"])[0]
        if not rel or rel not in self.allowed_sources:
            self._json({"ok": False, "error": "source is not registered for this case"})
            return
        if rel.startswith("parsed/"):
            target = (self.case_dir / rel).resolve()
            allowed_root = self.case_dir.resolve()
        else:
            target = (self.source_dir / rel).resolve()
            allowed_root = self.source_dir.resolve()
        try:
            target.relative_to(allowed_root)
        except ValueError:
            self._json({"ok": False, "error": "path escapes evidence root"})
            return
        if not target.is_file():
            self._json({"ok": False, "error": "file not found"})
            return
        try:
            size = target.stat().st_size
            with open(target, "rb") as fh:
                offset = max(0, int((params.get("offset") or ["0"])[0]))
                fh.seek(offset)
                limit = max(1024, min(512_000, int((params.get("limit") or ["200000"])[0])))
                raw = fh.read(limit)
                hasher = hashlib.sha256()
                fh.seek(0)
                while True:
                    block = fh.read(1024 * 1024)
                    if not block:
                        break
                    hasher.update(block)
        except (OSError, ValueError) as exc:
            self._json({"ok": False, "error": str(exc)})
            return
        sample = raw[:16384]
        printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b < 127 or b >= 160)
        binary = bool(sample) and (printable / len(sample) < 0.82 or (
            b"\x00" in sample and sample.count(b"\x00") / len(sample) > 0.12
        ))
        text = ""
        hexdump = ""
        if mode == "hex" or binary:
            mode = "hex"
            width = 16
            chunks = []
            for i in range(0, min(len(raw), 128_000), width):
                block = raw[i:i + width]
                hexpart = " ".join(f"{b:02x}" for b in block).ljust(width * 3 - 1)
                ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in block)
                chunks.append(f"{offset + i:08x}  {hexpart}  |{ascii_part}|")
            hexdump = "\n".join(chunks)
        else:
            text = raw.decode("utf-8", errors="replace")
        self._json({
            "ok": True,
            "path": rel,
            "size": size,
            "offset": offset,
            "limit": limit,
            "truncated": offset + len(raw) < size,
            "mode": mode,
            "binary": binary,
            "text": text,
            "hex": hexdump,
            "lines": text.count("\n") + (1 if text and not text.endswith("\n") else 0),
            "sha256": hasher.hexdigest(),
            "mime": mimetypes.guess_type(target.name)[0] or "application/octet-stream",
        })

    def do_GET(self) -> None:  # noqa: N802 - stdlib signature
        parsed = urlparse(self.path)
        route = unquote(parsed.path)
        if route in {"/", "/index.html"}:
            index = STATIC_DIR / "index.html"
            if not index.exists():
                self._send(500, b"UI files are missing", "text/plain; charset=utf-8")
                return
            self._send(200, index.read_bytes(), "text/html; charset=utf-8")
            return
        if route == "/graph.json":
            target = self.case_dir / "graph.json"
            if self.graph_payload is not None:
                self._send(200, self.graph_payload, "application/json; charset=utf-8")
            elif target.exists():
                self._send(200, target.read_bytes(), "application/json; charset=utf-8")
            else:
                self._send(404, b'{"error":"graph.json not found"}', "application/json")
            return
        if route == "/case.json":
            target = self.case_dir / "case.json"
            if target.exists():
                self._send(200, target.read_bytes(), "application/json; charset=utf-8")
            else:
                self._send(404, b'{"error":"case.json not found"}', "application/json")
            return
        if route == "/api/health":
            self._json({"ok": True, "version": __version__, "case": self.case_dir.name})
            return
        if route == "/api/source":
            self._source(parsed.query)
            return
        if route.startswith("/static/"):
            rel = route[len("/static/"):]
            target = (STATIC_DIR / rel).resolve()
            try:
                target.relative_to(STATIC_DIR.resolve())
            except ValueError:
                self._send(403, b"Forbidden", "text/plain; charset=utf-8")
                return
            if not target.is_file():
                self._send(404, b"Not found", "text/plain; charset=utf-8")
                return
            ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
            if target.suffix == ".js":
                ctype = "application/javascript; charset=utf-8"
            if target.suffix == ".css":
                ctype = "text/css; charset=utf-8"
            # JS/CSS carry the UI version; revalidate them on every load so a
            # browser does not keep an old interface after upgrading the tool.
            self._send(200, target.read_bytes(), ctype, cache=target.suffix not in {".js", ".css"})
            return
        self._send(404, b"Not found", "text/plain; charset=utf-8")


def make_server(case_dir: Path, port: int = 8765, host: str = "127.0.0.1") -> ThreadingHTTPServer:
    case_dir = case_dir.resolve()
    source_dir = Path(".")
    allowed: set[str] = set()
    try:
        case_meta = json.loads((case_dir / "case.json").read_text(encoding="utf-8"))
        source_dir = Path(case_meta.get("source_dir", ".")).resolve()
    except (OSError, ValueError):
        pass
    graph_payload = None
    try:
        graph = json.loads((case_dir / "graph.json").read_text(encoding="utf-8"))
        allowed = {str(s.get("path", "")) for s in graph.get("sources", []) if s.get("path")}
        # Upgrade the Summary index of cases scanned by 1.5.0 in memory. This
        # makes nested event_data IPs visible without rewriting evidence files.
        if ensure_ioc_index(graph):
            graph_payload = json.dumps(graph, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except (OSError, ValueError):
        pass
    handler = type("BoundCaseHandler", (CaseRequestHandler,), {
        "case_dir": case_dir,
        "source_dir": source_dir,
        "allowed_sources": allowed,
        "graph_payload": graph_payload,
    })
    last_error = None
    for candidate in range(port, port + 12):
        try:
            server = ThreadingHTTPServer((host, candidate), handler)
            server.daemon_threads = True
            return server
        except OSError as exc:
            last_error = exc
    raise OSError(f"Не удалось занять порт {port}..{port + 11}: {last_error}")


def serve_case(case_dir: Path, port: int = 8765, open_browser: bool = True) -> None:
    if not (case_dir / "graph.json").exists():
        raise FileNotFoundError(f"В каталоге кейса нет graph.json: {case_dir}")
    server = make_server(case_dir, port)
    actual_port = server.server_address[1]
    url = f"http://127.0.0.1:{actual_port}/"
    print(f"{APP_NAME}: {url}")
    print(f"Кейс: {case_dir}")
    print("Остановка: Ctrl+C")
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nОстановлено.")
    finally:
        server.server_close()
