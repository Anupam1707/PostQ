import time
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse

from api.index import _LOCK, _PRESENCE, _PRESENCE_TTL, _identity, _response


class handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        try:
            values = parse_qs(urlparse(self.path).query)
            identity_id = _identity(values.get("identity_id", [None])[0])
            now = time.time()
            with _LOCK:
                _PRESENCE[identity_id] = now
                peer_ids = sorted(
                    peer_id
                    for peer_id, seen in _PRESENCE.items()
                    if seen >= now - _PRESENCE_TTL and peer_id != identity_id
                )
            _response(self, 200, {"status": "ok", "peer_ids": peer_ids})
        except (KeyError, TypeError, ValueError):
            _response(self, 400, {"error": "invalid_request"})

    def log_message(self, *_args: object) -> None:
        return
