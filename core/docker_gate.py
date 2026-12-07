"""The only process that can open Docker's privileged socket. It accepts two fixed messages."""
import http.client
import json
import os
import socket
import socketserver
import time
from pathlib import Path
from urllib.parse import urlencode

MAX_BYTES=8_000_000


class Engine(http.client.HTTPConnection):
    def connect(self):
        self.sock=socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect("/var/run/docker.sock")


def fetch(request):
    if request==b"snapshot\n":
        path="/containers/json"
    elif request==b"event\n":
        query=urlencode({"until":int(time.time())+30,"filters":json.dumps({"type":["container"]})})
        path="/events?"+query
    else:
        raise ValueError("Unknown operation")
    conn=Engine("localhost",timeout=32 if request==b"event\n" else 8)
    try:
        conn.request("GET",path)
        response=conn.getresponse()
        if response.status!=200:
            raise OSError("Engine rejected inventory request")
        if request==b"event\n":
            response.readline(65536)
            return b"{}"
        data=response.read(MAX_BYTES+1)
        if len(data)>MAX_BYTES:
            raise ValueError("Snapshot too large")
        return data
    finally:
        conn.close()


def serve():
    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            self.connection.settimeout(4)
            try:
                raw=fetch(self.rfile.readline(12))
            except (ValueError,OSError,http.client.HTTPException):
                self.wfile.write(b"error\n")
                return
            self.wfile.write(b"ok\n"+raw)
    path=Path(os.environ.get("PORTMAN_ENGINE_GATE","/run/portman-engine/gate.sock"))
    path.parent.mkdir(exist_ok=True,parents=True)
    path.unlink(missing_ok=True)
    with socketserver.UnixStreamServer(str(path),Handler) as server:
        os.chmod(path,0o660)
        server.serve_forever()


def read_gate(operation):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client:
        client.settimeout(38 if operation=="event" else 12)
        client.connect(os.environ.get("PORTMAN_ENGINE_GATE","/run/portman-engine/gate.sock"))
        client.sendall(operation.encode()+b"\n")
        with client.makefile("rb") as stream:
            if stream.readline(8)!=b"ok\n":
                raise OSError("Docker inventory unavailable")
            raw=stream.read(MAX_BYTES+1)
            if len(raw)>MAX_BYTES:
                raise ValueError("Snapshot too large")
            return json.loads(raw)
