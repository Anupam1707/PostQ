from http.server import BaseHTTPRequestHandler

from api.index import _body, _relay, _response


class handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802
        try:
            _response(self, 200, _relay(_body(self)))
        except (KeyError, TypeError, ValueError):
            _response(self, 400, {"error": "invalid_request"})

    def log_message(self, *_args: object) -> None:
        return
