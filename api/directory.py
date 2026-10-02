from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse

from api.index import _BUNDLES, _LOCK, _identity, _response


class handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        try:
            values = parse_qs(urlparse(self.path).query)
            identity_id = _identity(values.get("identity_id", [None])[0])
            with _LOCK:
                bundle = _BUNDLES.get(identity_id)
            result = (
                {"status": "ok", "identity_id": identity_id, "bundle": bundle}
                if bundle
                else {"status": "not_found", "identity_id": identity_id}
            )
            _response(self, 200, result)
        except (KeyError, TypeError, ValueError):
            _response(self, 400, {"error": "invalid_request"})

    def log_message(self, *_args: object) -> None:
        return
