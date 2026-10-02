from http.server import BaseHTTPRequestHandler

from cyphra.constants import PROTOCOL_VERSION


class handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = (
            '{"service":"cyphra-relay","status":"ok","version":'
            f"{PROTOCOL_VERSION}" + "}"
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        return
