#!/usr/bin/env python3
"""Talk to the running Herdr server directly over its unix socket.

The bundled `herdr` CLI refuses to run when its protocol is newer than the
running server's; the server itself is happy to answer. Usage:

    ./herdrctl.py plugin.list
    ./herdrctl.py plugin.link '{"path": "/abs/path/to/plugin"}'
"""
import json
import os
import socket
import sys

SOCK = os.environ.get("HERDR_SOCKET_PATH",
                      os.path.expanduser("~/.config/herdr/herdr.sock"))


def call(method, params=None, timeout=10.0):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(SOCK)
    s.sendall((json.dumps({"id": "herdrctl", "method": method,
                           "params": params or {}}) + "\n").encode())
    buf = b""
    try:
        while b"\n" not in buf:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    finally:
        s.close()
    if not buf:
        return {"error": {"code": "empty_response", "message": "no reply"}}
    return json.loads(buf.decode("utf-8", "replace").splitlines()[0])


if __name__ == "__main__":
    method = sys.argv[1] if len(sys.argv) > 1 else "ping"
    params = json.loads(sys.argv[2]) if len(sys.argv) > 2 else {}
    reply = call(method, params)
    print(json.dumps(reply, indent=2))
    sys.exit(1 if "error" in reply else 0)
