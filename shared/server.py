import argparse
import getpass
import hmac
import ipaddress
import json
import os
import threading
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from agent.transport import MACHINE_PORT, manage
from core.service import Application
from shared import broker
from shared.common import Database, Problem, require
from shared.security import login, session, set_password

STATIC=Path(__file__).parent/"static"
PAGES={"core":("Overview","Discoveries","Groups","Port forwarding","Connections","Firewall","Cloudflare","Settings","Logs"),
       "agent":("Pairing","Terminal","System")}


def make_handler(app,machine=False):
    lock=threading.RLock()
    cookie_name="pm_"+app.role
    origin=os.environ.get("PORTMAN_ORIGIN","").rstrip("/")
    class Handler(BaseHTTPRequestHandler):
        server_version="Portman"
        sys_version=""
        def setup(self):
            super().setup()
            self.connection.settimeout(20)

        def log_message(self,*args):
            pass

        def send(self,status,body,mime="application/json",extra=None):
            if mime=="application/json":
                body=json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type",mime)
            self.send_header("Content-Length",str(len(body)))
            self.send_header("Cache-Control","no-store")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("Referrer-Policy","no-referrer")
            self.send_header("Content-Security-Policy","default-src 'self'; frame-ancestors 'none'; object-src 'none'; form-action 'self'; base-uri 'none'")
            for k,v in (extra or {}).items():
                self.send_header(k,v)
            self.end_headers()
            self.wfile.write(body)

        def browser_host(self):
            host=self.headers.get("Host","")
            require(host and (host==urlsplit(origin).netloc if origin else urlsplit("http://"+host).hostname in ("localhost","127.0.0.1","::1")),"Unrecognised management host",403)

        def current(self):
            c=SimpleCookie()
            c.load(self.headers.get("Cookie",""))
            return session(app.db,c[cookie_name].value if cookie_name in c else "")

        def dispatch(self):
            path=urlsplit(self.path)
            if not machine:
                self.browser_host()
            if self.command=="GET" and not machine:
                if path.path in ("/","/classic.css","/ui.js"):
                    filename={"/":"index.html","/classic.css":"classic.css","/ui.js":"ui.js"}[path.path]
                    mime={"index.html":"text/html; charset=utf-8","classic.css":"text/css","ui.js":"text/javascript"}[filename]
                    return self.send(200,(STATIC/filename).read_bytes().replace(b"__ROLE__",app.role.encode()) if filename=="index.html" else (STATIC/filename).read_bytes(),mime)
                require(path.path=="/api/state","Page not found",404)
                page=parse_qs(path.query).get("page",[PAGES[app.role][0]])[0]
                require(page in PAGES[app.role],"Page not found",404)
                return self.send(200,app.state(page,self.current()))
            require(self.command=="POST","Method unavailable",405)
            require(self.headers.get("Content-Type","").split(";")[0]=="application/json","Expected JSON",415)
            length=int(self.headers.get("Content-Length","0"))
            require(0<length<=65536,"Invalid request size",413)
            data=json.loads(self.rfile.read(length))
            require(isinstance(data,dict),"Expected a JSON object")
            if machine:
                require(path.path=="/manage","Page not found",404)
                with lock:
                    result=manage(app.db,app.local,self.client_address[0],self.connection.getsockname()[0],self.headers.get("Authorization",""),data)
                return self.send(200,result)
            require(self.headers.get("X-Portman")=="1","Browser request token required",403)
            actual=self.headers.get("Origin")
            require(not actual or actual==(origin or "http://"+self.headers["Host"]),"Unrecognised request origin",403)
            secure="; Secure" if origin.startswith("https://") else ""
            if path.path=="/api/login":
                token,csrf=login(app.db,data["password"])
                return self.send(200,{"csrf":csrf},extra={"Set-Cookie":f"{cookie_name}={token}; Path=/; HttpOnly; SameSite=Strict{secure}"})
            require(path.path=="/api/action","Page not found",404)
            with lock:
                s=self.current()
                require(hmac.compare_digest(self.headers.get("X-CSRF-Token",""),s["csrf"]),"Refresh the page and try again",403)
                action=data["action"]
                require(isinstance(action,str) and len(action)<40,"Invalid action")
                try:
                    result=app.action(action,data.get("data",{}),s)
                except Problem as exc:
                    app.db.audit(action,"Rejected · "+str(exc))
                    raise
                app.db.audit(action,"Completed")
            return self.send(200,result)

        def process(self):
            try:
                self.dispatch()
            except Problem as exc:
                self.send(exc.status,{"error":str(exc)})
            except (TypeError,ValueError,KeyError):
                self.send(400,{"error":"Invalid or missing field"})
            except (BrokenPipeError,ConnectionResetError):
                pass
            except Exception:
                import traceback
                traceback.print_exc()
                self.send(500,{"error":"Request failed. Inspect the service log."})
        do_GET=do_POST=process
    return Handler


class LimitedServer(ThreadingHTTPServer):
    daemon_threads=True
    def __init__(self,*args,**kwargs):
        self.slots=threading.BoundedSemaphore(24)
        super().__init__(*args,**kwargs)

    def process_request(self,request,address):
        if self.slots.acquire(blocking=False):
            try:
                super().process_request(request,address)
            except Exception:
                self.slots.release()
                raise
        else:
            self.shutdown_request(request)

    def process_request_thread(self,request,address):
        try:
            super().process_request_thread(request,address)
        finally:
            self.slots.release()


def machine_loop(app):
    handler=make_handler(app,True)
    server=None
    while True:
        try:
            address=app.local("listener")["address"]
            if server and server.server_address[0]!=address:
                server.server_close()
                server=None
            if address:
                if not server:
                    server=LimitedServer((address,MACHINE_PORT),handler)
                    server.timeout=2
                server.handle_request()
            else:
                time.sleep(2)
        except (OSError,Problem):
            if server:
                server.server_close()
                server=None
            time.sleep(3)


def recovery_loop(app):
    while True:
        try:
            app.steam.recover()
        except Problem:
            pass  # Keep the durable journal while either peer is offline.
        time.sleep(30)


def main():
    os.umask(0o077)
    p=argparse.ArgumentParser()
    p.add_argument("role",choices=PAGES)
    p.add_argument("command",choices=("serve","password","broker","discover","engine-gate","backup","recover"))
    args=p.parse_args()
    directory=os.environ.get("PORTMAN_DATA","/var/lib/portman")
    if args.command=="broker":
        return broker.serve(args.role,os.environ.get("PORTMAN_NETWORK_DATA","/var/lib/portman-net"))
    if args.command=="discover":
        from core.inventory import collect
        return collect(os.environ.get("PORTMAN_DISCOVERY_DIR","/run/portman-discovery"))
    if args.command=="engine-gate":
        from core.docker_gate import serve
        return serve()
    db=Database(directory)
    if args.command=="password":
        password=getpass.getpass("New administrator password: ")
        require(password==getpass.getpass("Confirm password: "),"Passwords differ")
        return set_password(db,password)
    if args.command=="recover":
        from shared.common import save
        require(input("Type RESET to clear Cloudflare second-factor enrolment: ")=="RESET","Cancelled")
        with db.transaction() as conn:
            save(conn,"cf.auth",None)
            save(conn,"cf.pending",{})
            conn.execute("DELETE FROM sessions")
        return db.audit("Local Cloudflare enrolment reset","Completed")
    if args.command=="backup":
        print(db.backup())
        return
    require(db.get("password"),"Set an administrator password before starting the web service")
    app=Application(args.role,db,broker.rpc)
    host=os.environ.get("PORTMAN_BIND","127.0.0.1")
    origin=os.environ.get("PORTMAN_ORIGIN","")
    require(ipaddress.ip_address(host).is_loopback or (args.role=="core" and origin.startswith("https://")),
            "A non-loopback Core listener requires an explicit HTTPS origin")
    if args.role=="agent":
        threading.Thread(target=machine_loop,args=(app,),daemon=True).start()
    else:
        threading.Thread(target=recovery_loop,args=(app,),daemon=True).start()
    port=int(os.environ.get("PORTMAN_PORT", "8780" if args.role=="core" else "8781"))
    with LimitedServer((host,port),make_handler(app)) as server:
        server.serve_forever()


if __name__=="__main__":
    main()
