"""Mock identity provider of the tests: key set and token endpoint.

The tests pass a signed ID token as the authorization code, and the token
endpoint hands it back. EspoCRM checks the token; this server checks nothing.
"""

import json
import pathlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs


class Provider(BaseHTTPRequestHandler):
    def answer(self, body: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path != "/jwks.json":
            self.send_error(404)
            return
        self.answer(pathlib.Path("/srv/jwks.json").read_bytes())

    def do_POST(self) -> None:
        if self.path != "/token":
            self.send_error(404)
            return
        form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        tokens = {"token_type": "Bearer", "access_token": "unused", "id_token": form["code"][0]}
        self.answer(json.dumps(tokens).encode())


ThreadingHTTPServer(("", 8000), Provider).serve_forever()
