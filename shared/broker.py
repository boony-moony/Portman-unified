import copy
import grp
import json
import os
import secrets
import socket
import socketserver
import threading
import time
import zipfile
from pathlib import Path

from shared.common import Problem, atomic, require
from shared.linux import Linux, run
from shared.model import fresh, update

LIMIT = 1024 * 1024


class Controller:
    def __init__(self,directory,role):
        self.path=Path(directory)
        self.path.mkdir(mode=0o700,parents=True,exist_ok=True)
        self.role=role
        self.lock=threading.RLock()
        for filename, generate in (("owner",lambda:secrets.token_hex(8)),("private.key",lambda:run("wg","genkey"))):
            if not (self.path/filename).exists():
                atomic(self.path/filename,generate()+"\n")
        self.public=run("wg","pubkey",stdin=(self.path/"private.key").read_text())
        self.linux=Linux(self.path,role,(self.path/"owner").read_text().strip())
        self.state=self.load("network.json",fresh())
        self.recover()

    def load(self,filename,default):
        return json.loads((self.path/filename).read_text()) if (self.path/filename).exists() else default

    def persist(self,state):
        p=state["peer"] or {}
        env="".join(f"PORTMAN_WG_{k.upper()}={v}\n" for k,v in sorted(p.items()) if k!="networks")
        atomic(self.path/".env",env)
        atomic(self.path/"network.json",json.dumps(state,indent=2))
        self.state=state

    def recover(self):
        job=self.load("pending.json",None)
        if job:
            # Always restore the last acknowledged state after an interrupted apply.
            self.linux.install(job["old"],job["new"])
            self.persist(job["old"])
            (self.path/"pending.json").unlink()
        if self.state["peer"]:
            self.linux.check(self.state)
            self.linux.install(self.state,self.state)

    def apply(self,candidate):
        require(not (self.path/"pending.json").exists(),"Network recovery pending. Inspect the broker service.",503)
        old=self.state
        self.linux.check(candidate,old)
        atomic(self.path/"pending.json",json.dumps({"old":old,"new":candidate}))
        try:
            self.linux.install(candidate,old)
            atomic(self.path/"previous.json",json.dumps(old))
            self.persist(candidate)
        except Exception:
            try:
                self.linux.install(old,candidate)
                self.persist(old)
            except Exception as recovery:
                raise Problem("Apply and rollback failed. Previous settings and recovery journal are retained.",503) from recovery
            (self.path/"pending.json").unlink()
            raise
        (self.path/"pending.json").unlink()
        return {"revision":candidate["revision"]}

    def handle(self,action,data):
        with self.lock:
            if action=="listener":
                return {"address":(self.state["peer"] or {}).get("local")}
            if action=="status":
                return dict(self.state, public_key=self.public, diagnostics=self.linux.inspect(self.state))
            if action=="inspect":
                return self.linux.inspect_existing(data["interface"])
            if action=="firewall.inspect":
                return self.linux.inspect_firewall()
            if action=="backup":
                dest=self.path/"backups"
                dest.mkdir(mode=0o700,exist_ok=True)
                file=dest/(time.strftime("%Y%m%d-%H%M%S")+"-"+secrets.token_hex(3)+".zip")
                with zipfile.ZipFile(file,"x",compression=zipfile.ZIP_DEFLATED) as archive:
                    os.chmod(file,0o600)
                    for filename in ("owner","private.key","network.json",".env","previous.json","policy.json","pending.json"):
                        if (self.path/filename).is_file():
                            archive.write(self.path/filename,filename)
                return {"file":file.name}
            if action=="rollback":
                previous=self.load("previous.json",None)
                require(previous is not None,"No previous network configuration")
                require(self.state["revision"]==data["revision"],"Configuration changed",409)
                previous["revision"]=self.state["revision"]+1
                return self.apply(previous)
            require(action in ("peer","steam","rule.claim","rule.save","rule.delete","firewall.save","firewall.delete"),"Unknown network action")
            require(data.get("public_key")!=self.public, "The peer key must belong to the other machine")
            candidate=update(copy.deepcopy(self.state),action,data,self.role)
            result=self.apply(candidate)
            if action in ("rule.save","rule.claim","firewall.save"):
                items=candidate["rules" if action.startswith("rule.") else "firewall"]
                result["id"]=data.get("id") or items[-1]["id"]
            return result


def rpc(action,data=None):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client:
        client.settimeout(55)
        try:
            client.connect(os.environ.get("PORTMAN_SOCKET","/run/portman/net.sock"))
            client.sendall(json.dumps({"action":action,"data":data or {}}).encode()+b"\n")
            with client.makefile("rb") as stream:
                reply=json.loads(stream.readline(LIMIT+1))
        except (OSError,ValueError) as exc:
            raise Problem("Network helper unavailable. Check its service and socket permissions.",503) from exc
    if "error" in reply:
        raise Problem(reply["error"],reply["status"])
    return reply["result"]


def serve(role,directory):
    controller=Controller(directory,role)
    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            self.connection.settimeout(8)
            try:
                line=self.rfile.readline(LIMIT+1)
                require(len(line)<=LIMIT,"Request too large")
                req=json.loads(line)
                response={"result":controller.handle(req["action"],req["data"])}
            except Problem as exc:
                response={"error":str(exc),"status":exc.status}
            except (KeyError,TypeError,ValueError):
                response={"error":"Invalid network request","status":400}
            except Exception:
                response={"error":"Network helper failed. Inspect service diagnostics.","status":500}
            self.wfile.write(json.dumps(response).encode()+b"\n")
    path=Path(os.environ.get("PORTMAN_SOCKET","/run/portman/net.sock"))
    path.parent.mkdir(parents=True,exist_ok=True)
    path.unlink(missing_ok=True)
    with socketserver.UnixStreamServer(str(path),Handler) as server:
        group=os.environ.get("PORTMAN_SOCKET_GROUP","portman")
        gid=int(group) if group.isdigit() else grp.getgrnam(group).gr_gid
        os.chown(path,-1,gid)
        os.chmod(path,0o660)
        server.serve_forever()
