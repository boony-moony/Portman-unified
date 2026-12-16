"""Real packet and process test. Only the outer launcher enters the disposable network namespace."""
import contextlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
PY=sys.executable
NODES=("vps","nas","client","game")


def run(*args,**kwargs):
    result = subprocess.run(args, text=True, capture_output=True, **kwargs)
    if result.returncode:
        raise subprocess.CalledProcessError(result.returncode, args, output=result.stdout, stderr=result.stderr)
    return result.stdout.strip()


def inside(node,*args,**kwargs):
    return run("ip","netns","exec",node,*args,**kwargs)


def wait(fn,timeout=20):
    deadline=time.monotonic()+timeout
    last_error = None
    while True:
        try:
            result=fn()
            if result:
                return result
        except (OSError,ValueError,subprocess.CalledProcessError) as exc:
            last_error = exc
        if time.monotonic()>=deadline:
            detail = getattr(last_error, "stderr", "") or str(last_error or "")
            raise RuntimeError("Timed out waiting for a test service. " + detail[-1600:]) from last_error
        time.sleep(.25)


def exercise(root,stack):
    run("mount","--make-rprivate","/")
    # Docker masks /proc/sys on the outer container. Use this private mount namespace's
    # procfs view for the network-specific sysctls changed in the nested test namespaces.
    run("mount","-t","proc","proc","/proc")
    run("mount","-t","tmpfs","tmpfs","/run")
    Path("/run/netns").mkdir()
    for node in NODES:
        run("ip","netns","add",node)
        inside(node,"ip","link","set","lo","up")
    run("ip","link","add","sw","type","bridge")
    run("ip","link","set","sw","up")
    for node,last in (("vps",10),("nas",20),("client",30)):
        dev="v-"+node
        run("ip","link","add",dev,"type","veth","peer","name","wan0","netns",node)
        run("ip","link","set",dev,"master","sw")
        run("ip","link","set",dev,"up")
        inside(node,"ip","addr","add",f"198.18.0.{last}/24","dev","wan0")
        inside(node,"ip","link","set","wan0","up")
    inside("nas","ip","link","add","games","type","veth","peer","name","game0","netns","game")
    for node,dev,addr in (("nas","games","172.28.254.1/24"),("game","game0","172.28.254.2/24")):
        inside(node,"ip","addr","add",addr,"dev",dev)
        inside(node,"ip","link","set",dev,"up")
    inside("game","ip","route","add","default","via","172.28.254.1")
    inside("nas","ip","route","add","default","via","198.18.0.30")
    for node in ("nas","vps"):
        inside(node,"sysctl","-qw","net.ipv4.ip_forward=1")
    processes=[]
    def start(node,args,env):
        log=open(root/(node+"-"+str(len(processes))+".log"),"w+")
        stack.callback(log.close)
        proc=subprocess.Popen(["ip","netns","exec",node,*args],env=env,cwd=ROOT,stdout=log,stderr=log)
        processes.append(proc)
        def reap():
            if proc.poll() is None:
                proc.terminate()
                try: proc.wait(3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        stack.callback(reap)
        return proc
    envs={}
    def call(node,action,data=None,remote=False):
        code=("from core.service import Application; from shared.common import Database; import os; "
              "from shared.broker import rpc; import sys,json; "
              "fn=Application('core',Database(os.environ['PORTMAN_DATA']),rpc).remote if sys.argv[3]=='1' else rpc; "
              "print(json.dumps(fn(sys.argv[1],json.loads(sys.argv[2]))))")
        return json.loads(inside(node,PY,"-c",code,action,json.dumps(data or {}),"1" if remote else "0",env=envs[node]))
    brokers={}
    for node,role in (("vps","agent"),("nas","core")):
        folder=root/node
        folder.mkdir()
        envs[node]=dict(os.environ,PYTHONPATH=str(ROOT),PORTMAN_SOCKET=str(folder/"net.sock"),PORTMAN_SOCKET_GROUP=str(os.getgid()),
                        PORTMAN_DATA=str(folder/"db"),PORTMAN_NETWORK_DATA=str(folder/"net"))
        brokers[node]=start(node,[PY,"-m","shared.server",role,"broker"],envs[node])
        wait(lambda:(folder/"net.sock").exists())
    vps,nas=call("vps","status"),call("nas","status")
    v="172.29.254.1"
    n="172.29.254.2"
    call("vps","peer",dict(revision=0,interface="pmt0",public_key=nas["public_key"],local=v,remote=n,listen=37466,wan="wan0"))
    call("nas","peer",dict(revision=0,interface="pmt1",public_key=vps["public_key"],local=n,remote=v,listen=37467,endpoint="198.18.0.10:37466"))
    wait(lambda:call("nas","status")["diagnostics"]["handshake"])
    # Run the real Agent web service, bootstrap a disposable admin, and use its browser API.
    from urllib.request import Request,urlopen
    inside("vps",PY,"-c","from shared.common import Database; from shared.security import set_password; import os; set_password(Database(os.environ['PORTMAN_DATA']),'namespace-test-password')",env=envs["vps"])
    agent=start("vps",[PY,"-m","shared.server","agent","serve"],envs["vps"])
    client_code="""import json,urllib.request,http.cookiejar
opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
def post(path,body,csrf=''):
 r=urllib.request.Request('http://127.0.0.1:8781'+path,data=json.dumps(body).encode(),headers={'Content-Type':'application/json','X-Portman':'1','X-CSRF-Token':csrf})
 return json.load(opener.open(r,timeout=3))
csrf=post('/api/login',{'password':'namespace-test-password'})['csrf']
print(post('/api/action',{'action':'issue'},csrf)['code'])"""
    code=wait(lambda:inside("vps",PY,"-c",client_code))
    wait(lambda:call("nas","pair",{"code":code},True))
    new=call("nas","rule.save",dict(revision=1,label="Packet test",protocol="both",public=30420,destination=n,target=30421),True)
    assert new["id"]
    echo="""import socket, threading,sys
def serve(transport):
 s=socket.socket(type=transport);s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('0.0.0.0',int(sys.argv[1])))
 if transport==socket.SOCK_STREAM:
  s.listen()
  while True:
   c,a=s.accept(); c.recv(32);c.sendall(a[0].encode());c.close()
 else:
  while True:
   _,a=s.recvfrom(32);s.sendto(a[0].encode(),a)
threading.Thread(target=serve,args=(socket.SOCK_DGRAM,),daemon=True).start();serve(socket.SOCK_STREAM)"""
    start("nas",[PY,"-c",echo,"30421"],envs["nas"])
    start("client",[PY,"-c",echo,"30422"],os.environ.copy())
    def packet(src,proto,host,port):
        code="import socket,sys;s=socket.socket(type=getattr(socket,sys.argv[1]));s.settimeout(3);s.connect((sys.argv[2],int(sys.argv[3])));s.send(b'test');print(s.recv(64).decode())"
        return inside(src,PY,"-c",code,"SOCK_STREAM" if proto=="tcp" else "SOCK_DGRAM",host,str(port))
    for proto in ("tcp","udp"):
        assert wait(lambda:packet("client",proto,"198.18.0.10",30420))==v
    before=inside("nas","ip","route","show","default")
    steam=dict(enabled=True,cidr="172.28.254.0/24",table=31987)
    call("nas","steam",dict(steam,revision=new["revision"]),True)
    call("nas","steam",dict(steam,revision=1))
    assert packet("game","tcp","198.18.0.30",30422)=="198.18.0.10"
    assert inside("nas","ip","route","show","default")==before
    # Preserve an unrelated host chain across restart and edits.
    inside("vps","iptables","-N","FOREIGN_KEEP")
    agent.terminate()
    agent.wait(5)
    brokers["vps"].terminate()
    brokers["vps"].wait(5)
    assert packet("client","udp","198.18.0.10",30420)==v
    start("vps",[PY,"-m","shared.server","agent","broker"],envs["vps"])
    restored=wait(lambda:call("vps","status"))
    assert restored["rules"][0]["id"]==new["id"] and restored["public_key"]==vps["public_key"]
    call("vps","rule.delete",{"id":new["id"],"revision":restored["revision"]})
    try:
        packet("client","tcp","198.18.0.10",30420)
    except subprocess.CalledProcessError:
        pass
    else:
        raise AssertionError("Removed TCP forwarding rule still accepted a new connection")
    assert "FOREIGN_KEEP" in inside("vps","iptables","-S","FOREIGN_KEEP")
    print("PASS · WireGuard handshake, pairing, TCP/UDP DNAT and return NAT, Steam source routing, management outage, persistence and removal",flush=True)


if __name__=="__main__":
    if not sys.platform.startswith("linux") or os.geteuid()!=0:
        sys.exit("Use a disposable Linux environment with root and network namespace support.")
    if sys.argv[1:]!=["--isolated"]:
        os.execvp("unshare",["unshare","--mount","--net","--fork",PY,str(Path(__file__).resolve()),"--isolated"])
    # Running the inner entry directly must never operate in the host network/mount namespaces.
    for ns in ("net","mnt"):
        if os.stat("/proc/self/ns/"+ns).st_ino==os.stat("/proc/1/ns/"+ns).st_ino:
            sys.exit("Refusing to run outside an isolated "+ns+" namespace")
    with tempfile.TemporaryDirectory() as temp:
        root=Path(temp)
        try:
            with contextlib.ExitStack() as stack:
                exercise(root,stack)
        except BaseException as exc:
            if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
                print(exc.stderr[-2400:], file=sys.stderr)
            for path in root.glob("*.log"):
                print(path.name,path.read_text()[-1800:],file=sys.stderr)
            raise
