"""Agent-side client of the orchestrator socket (used by every worker, and by a human or an
interactive AI session from the shell)::

    python -m framechain.client --socket S --token-file F claim '{"kinds":["motion_manifest"]}'
"""
import argparse
import base64
import http.client
import json
import socket
import sys


class AgentClient:
    def __init__(self, socket_path, token):
        self.socket_path, self.token = socket_path, token

    def call(self, route, body=None, timeout=300):
        conn = http.client.HTTPConnection("localhost", timeout=timeout)
        conn.sock = socket.socket(socket.AF_UNIX)
        conn.sock.settimeout(timeout)
        conn.sock.connect(self.socket_path)
        conn.request("POST", "/" + route.lstrip("/"), json.dumps(body or {}),
                     {"Authorization": "Bearer " + self.token, "Content-Type": "application/json"})
        resp = conn.getresponse()
        data = json.loads(resp.read() or b"{}")
        conn.close()
        if resp.status != 200:
            raise RuntimeError("%s -> %d %s" % (route, resp.status, data.get("error")))
        return data

    def put(self, task, raw):
        return self.call("artifact/put", {"task": task, "base64": base64.b64encode(raw).decode()})

    def get(self, task, sha256):
        data = self.call("artifact/get", {"task": task, "sha256": sha256})
        return base64.b64decode(data["base64"]), data


def read_token(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read().strip()


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m framechain.client")
    ap.add_argument("--socket", required=True)
    ap.add_argument("--token-file", required=True)
    ap.add_argument("route")
    ap.add_argument("body", nargs="?", default="{}", help="JSON body, or @file.json")
    a = ap.parse_args(argv)
    body = a.body
    if body.startswith("@"):
        with open(body[1:], encoding="utf-8") as handle:
            body = handle.read()
    out = AgentClient(a.socket, read_token(a.token_file)).call(a.route, json.loads(body))
    json.dump(out, sys.stdout, ensure_ascii=False, indent=1)
    print()


if __name__ == "__main__":
    main()
