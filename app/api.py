"""Read-only HTTP API over the per-interface resolver views."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from . import __version__


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def make_handler(registry):
    class Handler(BaseHTTPRequestHandler):
        server_version = "diag-discovery/" + __version__
        protocol_version = "HTTP/1.1"

        def _respond(self, status: int, payload: object) -> None:
            body = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802 - http.server naming
            try:
                status, payload = self._route()
            except ApiError as exc:
                self._respond(exc.status, {"error": exc.message})
            except Exception as exc:  # pragma: no cover - last-resort guard
                self._respond(500, {"error": f"internal error: {exc}"})
            else:
                self._respond(status, payload)

        def _not_allowed(self) -> None:
            body = json.dumps({"error": "read-only API; use GET"}).encode("utf-8")
            self.send_response(405)
            self.send_header("Allow", "GET")
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_POST = _not_allowed
        do_PUT = _not_allowed
        do_PATCH = _not_allowed
        do_DELETE = _not_allowed

        def _route(self) -> tuple[int, object]:
            split = urlsplit(self.path)
            parts = [part for part in split.path.split("/") if part]
            query = parse_qs(split.query)
            if not parts:
                return 200, {
                    "service": "diagnostic endpoint discovery",
                    "version": __version__,
                    "read_only": True,
                    "paths": [
                        "/healthz",
                        "/v1/interfaces",
                        "/v1/interfaces/{id}",
                        "/v1/interfaces/{id}/records",
                        "/v1/interfaces/{id}/events",
                        "/v1/endpoints",
                        "/v1/events",
                    ],
                }
            if parts == ["healthz"]:
                return 200, {"ok": True, "version": __version__}
            if parts[0] != "v1":
                raise ApiError(404, "unknown path")

            if parts[1:] == ["interfaces"]:
                return 200, {"interfaces": registry.status()["interfaces"]}
            if parts[1:] == ["endpoints"]:
                status = registry.status()
                return 200, {
                    "connectable": status["connectable"],
                    "interfaces": [
                        {
                            "id": item["id"],
                            "state": item["state"],
                            "ipv4": item["ipv4"],
                            "port": item["port"],
                            "endpoint": item["endpoint"],
                            "hold_until": item["hold_until"],
                        }
                        for item in status["interfaces"]
                    ],
                }
            if parts[1:] == ["events"]:
                limit = _int_query(query, "limit", 50, 0, 1000)
                return 200, {"events": registry.events(limit)}

            if len(parts) >= 3 and parts[1] == "interfaces":
                iface_id = parts[2]
                if iface_id not in registry.interface_ids():
                    raise ApiError(404, f"unknown interface {iface_id!r}")
                if len(parts) == 3:
                    return 200, registry.status(iface_id)["interfaces"][0]
                if parts[3:] == ["records"]:
                    records = registry.records(iface_id)
                    assert records is not None
                    return 200, records
                if parts[3:] == ["events"]:
                    limit = _int_query(query, "limit", 50, 0, 1000)
                    return 200, {"events": registry.events(limit, iface_id)}
            raise ApiError(404, "unknown path")

        def log_message(self, fmt: str, *args) -> None:  # noqa: A003
            return  # container logs stay focused on lifecycle messages

    return Handler


def _int_query(query: dict, name: str, default: int, low: int, high: int) -> int:
    values = query.get(name)
    if not values:
        return default
    try:
        value = int(values[0])
    except ValueError as exc:
        raise ApiError(400, f"{name} must be an integer") from exc
    if not low <= value <= high:
        raise ApiError(400, f"{name} must be in {low}..{high}")
    return value


def serve(registry, host: str, port: int) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), make_handler(registry))
    server.daemon_threads = True
    return server
