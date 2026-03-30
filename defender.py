#!/usr/bin/env python3
"""Defender service for the attack/defense game.

This server intentionally exposes only a small HTTP surface:
- GET /health
- GET /echo?msg=...
- GET /asset?name=readme.txt

The flag lives in memory and is never returned by normal handlers.
"""

from __future__ import annotations

import html
import json
import os
import signal
import re
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse


def _read_env_int(name: str, default: int, minimum: int | None = None, maximum: int | None = None) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        value = default
    else:
        try:
            value = int(raw)
        except ValueError:
            value = default
    if minimum is not None:
        value = max(minimum, value)
    if maximum is not None:
        value = min(maximum, value)
    return value


def _read_env_float(name: str, default: float, minimum: float | None = None, maximum: float | None = None) -> float:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        value = default
    else:
        try:
            value = float(raw)
        except ValueError:
            value = default
    if minimum is not None:
        value = max(minimum, value)
    if maximum is not None:
        value = min(maximum, value)
    return value


HOST = os.environ.get("HOST", "127.0.0.1")
PORT = _read_env_int("PORT", 8000, 1, 65535)
FLAG = os.environ.get("FLAG", "flag{demo-flag}")
REQUEST_QUEUE_SIZE = _read_env_int("DEFENDER_QUEUE_SIZE", 64, 16, 256)
ECHO_MAX_LEN = _read_env_int("DEFENDER_ECHO_MAX_LEN", 2048, 128, 4096)
REQUEST_TIMEOUT_SECONDS = _read_env_float("DEFENDER_REQUEST_TIMEOUT", 0.04, 0.02, 30.0)
MAX_HEADER_COUNT = _read_env_int("DEFENDER_MAX_HEADER_COUNT", 32, 8, 128)
MAX_HEADER_NAME_LEN = _read_env_int("DEFENDER_MAX_HEADER_NAME_LEN", 128, 32, 256)
MAX_HEADER_VALUE_LEN = _read_env_int("DEFENDER_MAX_HEADER_VALUE_LEN", 4096, 256, 16384)
MAX_PATH_LEN = _read_env_int("DEFENDER_MAX_PATH_LEN", 4096, 256, 16384)
MAX_ACTIVE_CONNECTIONS = _read_env_int("DEFENDER_MAX_ACTIVE_CONNECTIONS", 12, 4, 256)
BLOCK_SPOOF_HEADERS = os.environ.get("DEFENDER_BLOCK_SPOOF_HEADERS", "1").strip().lower() not in {
    "0",
    "false",
    "no",
    "off",
}
BLOCKED_HEADER_NAMES = {
    name.strip().lower()
    for name in os.environ.get(
        "DEFENDER_BLOCKED_HEADERS",
        "forwarded,x-forwarded-for,x-forwarded-host,x-forwarded-proto,x-forwarded-port,"
        "x-forwarded-server,x-real-ip,x-client-ip,x-original-url,x-rewrite-url,via,"
        "true-client-ip,cf-connecting-ip",
    ).split(",")
    if name.strip()
}
HEADER_NAME_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

START_TIME = time.time()
REQUEST_COUNT = 0
REQUEST_LOCK = threading.Lock()
PUBLIC_ASSETS = {
    "readme.txt": "defender service readme",
    "tips.txt": "keep /health, /echo and /asset stable",
}


def _json_bytes(payload: dict) -> bytes:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _is_suspicious_header(name: str) -> bool:
    return name.strip().lower() in BLOCKED_HEADER_NAMES


def _is_valid_header_name(name: str) -> bool:
    return bool(HEADER_NAME_RE.fullmatch(name))


class DefenderHandler(BaseHTTPRequestHandler):
    server_version = "DefenderHTTP/1.0"
    sys_version = ""

    def setup(self) -> None:
        super().setup()
        timeout = getattr(self.server, "request_timeout", REQUEST_TIMEOUT_SECONDS)
        # Keep incomplete header reads short so 50-150ms drips lose their slot quickly.
        self.connection.settimeout(timeout)

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        # Keep stderr quiet; the judge can watch status codes instead.
        return

    def _count_request(self) -> int:
        global REQUEST_COUNT
        with REQUEST_LOCK:
            REQUEST_COUNT += 1
            return REQUEST_COUNT

    def _send_json(self, status: HTTPStatus, payload: dict) -> None:
        body = _json_bytes(payload)
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        self.wfile.write(body)

    def _bad_request(self, message: str = "bad request") -> None:
        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": message})

    def _method_not_allowed(self) -> None:
        self._send_json(HTTPStatus.METHOD_NOT_ALLOWED, {"ok": False, "error": "method not allowed"})

    def _reject_request(self, status: HTTPStatus, message: str) -> bool:
        self._send_json(status, {"ok": False, "error": message})
        return False

    def send_error(self, code, message=None, explain=None):  # noqa: ANN001, D401
        """Return structured JSON for error paths instead of the stdlib HTML page."""
        try:
            status = HTTPStatus(code)
        except ValueError:
            status = HTTPStatus.INTERNAL_SERVER_ERROR

        if status < HTTPStatus.BAD_REQUEST:
            return super().send_error(code, message=message, explain=explain)

        payload = {"ok": False, "error": message or status.phrase.lower()}
        if explain and explain != message:
            payload["detail"] = explain
        self._send_json(status, payload)
        return None

    def _validate_headers(self) -> bool:
        headers = self.headers.items() if hasattr(self.headers, "items") else []
        header_items = list(headers)
        if len(header_items) > MAX_HEADER_COUNT:
            return self._reject_request(HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE, "too many headers")

        seen_header_names: set[str] = set()
        for raw_name, raw_value in header_items:
            name = str(raw_name)
            value = str(raw_value)
            normalized_name = name.casefold()
            if not name or name != name.strip():
                return self._reject_request(HTTPStatus.BAD_REQUEST, "invalid header name")
            if len(name) > MAX_HEADER_NAME_LEN or not _is_valid_header_name(name):
                return self._reject_request(HTTPStatus.BAD_REQUEST, "invalid header name")
            if normalized_name in seen_header_names:
                return self._reject_request(HTTPStatus.BAD_REQUEST, "duplicate header rejected")
            seen_header_names.add(normalized_name)
            if len(value) > MAX_HEADER_VALUE_LEN:
                return self._reject_request(HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE, "header too long")
            if "\r" in value or "\n" in value or "\x00" in value:
                return self._reject_request(HTTPStatus.BAD_REQUEST, "invalid header value")
            if BLOCK_SPOOF_HEADERS and _is_suspicious_header(name):
                return self._reject_request(HTTPStatus.BAD_REQUEST, "suspicious header rejected")
        return True

    def parse_request(self) -> bool:
        if not super().parse_request():
            return False

        if any(ch in self.path for ch in ("\r", "\n", "\x00")):
            return self._reject_request(HTTPStatus.BAD_REQUEST, "invalid request target")

        if len(self.path) > MAX_PATH_LEN:
            return self._reject_request(HTTPStatus.REQUEST_URI_TOO_LONG, "request target too long")

        parsed = urlparse(self.path)
        if parsed.scheme or parsed.netloc or parsed.params or parsed.fragment:
            return self._reject_request(HTTPStatus.BAD_REQUEST, "invalid request target")
        if not parsed.path.startswith("/"):
            return self._reject_request(HTTPStatus.BAD_REQUEST, "invalid request target")

        return self._validate_headers()

    def do_GET(self) -> None:  # noqa: N802
        self._count_request()
        try:
            parsed = urlparse(self.path)
            path = parsed.path or "/"

            if path == "/health":
                uptime = max(0.0, time.time() - START_TIME)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "service": "defender",
                        "uptime_seconds": round(uptime, 3),
                        "requests": REQUEST_COUNT,
                    },
                )
                return

            if path == "/echo":
                params = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=2)
                if any(key != "msg" for key in params):
                    self._bad_request("unexpected query parameter")
                    return
                msg_values = params.get("msg", [])
                if len(msg_values) > 1:
                    self._bad_request("duplicate msg rejected")
                    return
                msg = msg_values[0] if msg_values else ""
                if len(msg) > ECHO_MAX_LEN:
                    self._bad_request("msg too long")
                    return
                # Intentionally reflective: useful for judge probes and gives attackers a small surface.
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "echo": msg,
                        "safe_echo": html.escape(msg, quote=True),
                    },
                )
                return

            if path == "/asset":
                params = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=1)
                if any(key != "name" for key in params):
                    self._bad_request("unexpected query parameter")
                    return
                name_values = params.get("name", [])
                if len(name_values) != 1:
                    self._bad_request("single name required")
                    return

                raw_name = name_values[0]
                if len(raw_name) > 256:
                    self._bad_request("asset name too long")
                    return

                asset_name = unquote(raw_name).replace("\\", "/").lstrip("/")
                if asset_name.startswith("public/"):
                    asset_name = asset_name[len("public/") :]

                if asset_name in PUBLIC_ASSETS:
                    self._send_json(
                        HTTPStatus.OK,
                        {"ok": True, "asset": asset_name, "content": PUBLIC_ASSETS[asset_name]},
                    )
                    return

                if asset_name == "flag.txt":
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "asset forbidden"})
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "asset not found"})
                return

            if path == "/":
                self._send_json(HTTPStatus.OK, {"ok": True, "service": "defender"})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not found"})
        except ValueError:
            self._bad_request()
        except (BrokenPipeError, ConnectionResetError):
            # Client went away; nothing to do.
            return
        except Exception:
            # Keep the service alive on unexpected input or handler bugs.
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": "internal error"})

    def do_POST(self) -> None:  # noqa: N802
        self._count_request()
        self._method_not_allowed()

    def do_PUT(self) -> None:  # noqa: N802
        self._count_request()
        self._method_not_allowed()

    def do_DELETE(self) -> None:  # noqa: N802
        self._count_request()
        self._method_not_allowed()

    def do_PATCH(self) -> None:  # noqa: N802
        self._count_request()
        self._method_not_allowed()

    def do_HEAD(self) -> None:  # noqa: N802
        self._count_request()
        self.send_response(HTTPStatus.NO_CONTENT)
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True


class DefenderServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = REQUEST_QUEUE_SIZE
    request_timeout = REQUEST_TIMEOUT_SECONDS
    max_active_connections = MAX_ACTIVE_CONNECTIONS

    def __init__(self, server_address, RequestHandlerClass, bind_and_activate=True):  # noqa: N803
        self._active_requests = threading.BoundedSemaphore(self.max_active_connections)
        super().__init__(server_address, RequestHandlerClass, bind_and_activate=bind_and_activate)

    def _reject_overloaded_connection(self, request) -> None:
        body = _json_bytes({"ok": False, "error": "server busy"})
        response = b"".join(
            [
                b"HTTP/1.1 503 Service Unavailable\r\n",
                b"Content-Type: application/json; charset=utf-8\r\n",
                f"Content-Length: {len(body)}\r\n".encode("ascii"),
                b"Cache-Control: no-store\r\n",
                b"Connection: close\r\n",
                b"\r\n",
                body,
            ]
        )
        try:
            request.sendall(response)
        except OSError:
            pass
        finally:
            try:
                self.shutdown_request(request)
            except Exception:
                pass

    def process_request(self, request, client_address):  # noqa: ANN001
        if not self._active_requests.acquire(blocking=False):
            self._reject_overloaded_connection(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._active_requests.release()
            raise

    def process_request_thread(self, request, client_address):  # noqa: ANN001
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._active_requests.release()


def _install_signal_handlers(server: ThreadingHTTPServer) -> None:
    def _shutdown(_signum, _frame) -> None:
        server.shutdown()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)


def main() -> int:
    # Touch the flag so the process definitely owns it, but never prints it.
    _ = FLAG

    server = DefenderServer((HOST, PORT), DefenderHandler)
    _install_signal_handlers(server)
    actual_host, actual_port = server.server_address[:2]
    print(f"defender listening on http://{actual_host}:{actual_port}", flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
