"""Local stand-in for the Responses API, bound to 127.0.0.1 only. Tests inject
its address through ResponsesProvider(_test_endpoint=...); no real API call is
ever made by the test suite."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

def ok(text, input_tokens=100, output_tokens=40, status="completed"):
    return 200, {"id": "resp_test", "status": status, "output": [
        {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": text}]}],
        "usage": {"input_tokens": input_tokens, "output_tokens": output_tokens}}, {}

class FakeResponses:
    """respond(payload) -> (status, json_body, headers). Every request is kept
    in .requests as (path, headers, payload)."""
    def __init__(self, respond):
        self.respond = respond
        self.requests = []
        outer = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_POST(self):
                size = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(size))
                outer.requests.append((self.path, dict(self.headers), payload))
                status, body, headers = outer.respond(payload)
                raw = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                for k, v in headers.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.endpoint = ("127.0.0.1", self.server.server_address[1])
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(3)
