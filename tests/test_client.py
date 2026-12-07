"""The refresh client does not follow a redirect."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cert_issuer.client import post_json


def test_redirect_is_not_followed():
    hits = []

    class Handler(BaseHTTPRequestHandler):

        def do_POST(self):
            if self.path == "/v1/certs/refresh":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{self.server.server_address[1]}/landed")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            hits.append(self.path)
            body = json.dumps({"ok": True}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _format, *_args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        status, body = post_json(f"http://127.0.0.1:{port}/v1/certs/refresh", {"cert": {}})
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()

    assert status == 302
    assert hits == []
    assert body != {"ok": True}
