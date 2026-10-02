from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse

from api.index import _identity, _poll, _response


class handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        try:
            values = parse_qs(urlparse(self.path).query)
            identity_id = _identity(values.get("identity_id", [None])[0])
            _response(self, 200, _poll(identity_id))
        except (KeyError, TypeError, ValueError):
            _response(self, 400, {"error": "invalid_request"})

    def log_message(self, *_args: object) -> None:
        return
