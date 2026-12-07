import base64
import copy
import io
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from unittest.mock import patch

from agent.transport import manage
from core.inventory import change, default_groups, filtered, normalise, occupancy
from core.service import Application
from shared import PROTOCOL
from shared.broker import Controller
from shared.common import Database, Problem, atomic, key, read, subnet
from shared.linux import conflicts, render_table, specifications
from shared.model import fresh, update
from shared.security import cf_begin, cf_unlock, login, otp, pairing_code, redeem, session, set_password
from shared.server import make_handler

TEST_KEY=base64.b64encode(bytes(range(32))).decode()
PEER=dict(local="172.22.0.1",remote="172.22.0.2",interface="pmtest",wan="uplink0",listen=33461,public_key=TEST_KEY)
RULE=dict(label="Game",public=4568,destination="172.22.0.2",target=5678,protocol="both",enabled=True,steam=False)
PASSWORD="temporary test password"


def configured():
    return update(fresh(),"peer",dict(PEER,revision=0),"agent")


def add(state,data=RULE):
    return update(state,"rule.save",dict(data,revision=state["revision"]),"agent")


class Files(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db=Database(self.temp.name)


class ModelTests(unittest.TestCase):
    def test_validation(self):
        for bad in ("!junk!","",base64.b64encode(bytes(32)).decode()):
            with self.subTest(bad=bad),self.assertRaises(Problem): key(bad)
        for bad in ("0.0.0.0/0","127.0.0.0/8","192.168.9.1/24"):
            with self.subTest(bad=bad),self.assertRaises(Problem): subnet(bad)

    def test_no_execution_syntax_in_network_inputs(self):
        for k,v in (("interface","dev;touch x"),("wan","-n"),("remote","8.8.8.8 && id"),("listen",65536)):
            with self.subTest(k=k),self.assertRaises(Problem):
                update(fresh(),"peer",dict(PEER,revision=0,**{k:v}),"agent")

    def test_peer_network_is_explicit(self):
        with self.assertRaisesRegex(Problem,"outside"):
            add(configured(),dict(RULE,destination="192.168.5.6"))
        state=update(fresh(),"peer",dict(PEER,revision=0,networks="192.168.5.0/24"),"agent")
        self.assertEqual(add(state,dict(RULE,destination="192.168.5.6"))["revision"],2)

    def test_optimistic_revision_and_rule_edit(self):
        state=add(configured())
        with self.assertRaisesRegex(Problem,"changed"):
            update(state,"rule.delete",dict(id=state["rules"][0]["id"],revision=0),"agent")
        ident=state["rules"][0]["id"]
        update(state,"rule.save",dict(RULE,id=ident,public=4900,revision=2),"agent")
        self.assertEqual([(r["id"],r["public"]) for r in state["rules"]],[(ident,4900)])

    def test_both_conflicts_with_each_transport(self):
        for proto in ("tcp","udp"):
            state=add(configured())
            with self.assertRaisesRegex(Problem,"already"):
                add(state,dict(RULE,protocol=proto))
        state=add(configured(),dict(RULE,protocol="tcp"))
        self.assertEqual(len(add(state,dict(RULE,protocol="udp"))["rules"]),2)

    def test_management_listener_and_firewall_conflict(self):
        with self.assertRaisesRegex(Problem,"WireGuard"):
            add(configured(),dict(RULE,public=PEER["listen"]))
        firewall=dict(label="policy",public=22,protocol="tcp",source="0.0.0.0/0",action="drop")
        with self.assertRaisesRegex(Problem,"management"):
            update(configured(),"firewall.save",dict(firewall,revision=1),"agent")
        state=update(configured(),"firewall.save",dict(firewall,public=9999,revision=1),"agent")
        with self.assertRaisesRegex(Problem,"Another"):
            update(state,"firewall.save",dict(firewall,public=9999,revision=2),"agent")

    def test_steam_designation_independent(self):
        state=add(configured(),dict(RULE,steam=True))
        rules=specifications(state,"agent")
        self.assertFalse(any("172.21." in x for v in rules.values() for x in v))
        update(state,"steam",dict(enabled=True,cidr="172.21.0.0/24",table=45000,revision=2),"agent")
        self.assertIn("-s 172.21.0.0/24 -o uplink0 -j MASQUERADE",specifications(state,"agent")["PMU_NAT"])
        self.assertEqual(state["rules"][0]["steam"],True)

    def test_nat_is_bounded_to_ingress_and_original_public_port(self):
        rules=specifications(add(configured()),"agent")
        for r in rules["PMU_PRE"]:
            self.assertIn("-i uplink0",r)
            self.assertIn("DNAT --to-destination 172.22.0.2:5678",r)
        self.assertTrue(all("--ctorigdstport 4568" in r and "-o pmtest" in r for r in rules["PMU_NAT"]))
        self.assertTrue(any("-i pmtest" in r and "49172" in r for r in rules["PMU_IN"]))

    def test_unowned_chain_and_external_dnat(self):
        state=add(configured())
        with self.assertRaisesRegex(Problem,"unknown owner"):
            render_table("nat",":PMU_PRE - [0:0]",specifications(state,"agent"),"owner")
        for text in ("-A DOCKER -p udp --dport 4568 -j DNAT","-A PREROUTING -p tcp -m multiport --dports 4500:4600,7000 -j REDIRECT"):
            with self.assertRaises(Problem):conflicts(state,text,"")
        conflicts(state,"-A DOCKER -p tcp --dport 4569 -j DNAT","")
        with self.assertRaises(Problem):conflicts(state,"","tcp LISTEN 0 12 0.0.0.0:4568 0.0.0.0:*")

    def test_restore_preserves_unrelated_chains_and_disables_only_owned(self):
        saved=":OTHER - [0:0]\n:PMU_PRE - [0:0]\n-A PREROUTING -m comment --comment owner -j PMU_PRE\n-A OTHER -j RETURN"
        script=render_table("nat",saved,specifications(fresh(),"agent"),"owner")
        self.assertIn("-X PMU_PRE",script)
        self.assertNotIn("OTHER",script)
        self.assertNotIn("-F PREROUTING",script)


class InventoryTests(Files):
    def test_bindings_and_host_network(self):
        data=[{"Id":"a"*64,"Names":["/game"],"Labels":{},"Ports":[{"PrivatePort":90,"PublicPort":4568,"Type":"tcp","IP":"0.0.0.0"},{"PrivatePort":90,"PublicPort":4568,"Type":"udp","IP":"0.0.0.0"},{"PrivatePort":8080,"Type":"tcp"}]},
              {"Id":"b"*64,"Names":["/host"],"HostConfig":{"NetworkMode":"host"}}]
        rows=normalise(data)
        self.assertEqual([r["kind"] for r in rows],["published","published","internal","host network"])
        self.assertIsNone(rows[2]["port"])
        selected=filtered(rows,{"4568":"ignore","9000":"watch"})
        self.assertEqual([r["kind"] for r in selected],["internal","host network","watched"])

    def test_manual_occupancy_dedup_and_persistence(self):
        with self.db.transaction() as db:
            change(db,"mark",{"id":"games","port":4568})
            change(db,"mark",{"id":"games","port":4568})
        groups=Database(self.temp.name).get("groups")
        self.assertEqual(groups[0]["marks"],[4568])
        occupied=occupancy(groups,[dict(kind="published",port=4568)]*2,[dict(public=4568,enabled=True)])
        self.assertEqual(occupied[0]["occupied"],[{"port":4568,"sources":["discovered","forwarded","manual"]}])
        with self.db.transaction() as db:change(db,"unmark",{"id":"games","port":4568})
        self.assertEqual(self.db.get("groups")[0]["marks"],[])

    def test_custom_group_lifecycle(self):
        with self.db.transaction() as db:
            change(db,"group.save",dict(name="Voice",low=6000,high=6050))
            custom=read(db,"groups")[1]
            change(db,"group.save",dict(name="Audio",low=6000,high=6060,id=custom["id"]))
            change(db,"group.delete",dict(id=custom["id"]))
        self.assertEqual(self.db.get("groups"),default_groups())

    def test_group_cannot_orphan_manual_port(self):
        with self.db.transaction() as db:change(db,"mark",dict(id="outside",port=6111))
        with self.assertRaises(Problem),self.db.transaction() as db:
            change(db,"group.save",dict(name="Audio",low=6100,high=6200))


class SecurityTests(Files):
    def test_pair_code_single_use_and_expiry(self):
        code=pairing_code(self.db)["code"]
        token=redeem(self.db,code,"key")["token"]
        self.assertNotEqual(self.db.get("agent.auth")["hash"],token)
        with self.assertRaises(Problem):redeem(self.db,code,"key")
        code=pairing_code(self.db)["code"]
        with patch("shared.security.time.time",return_value=time.time()+301),self.assertRaises(Problem):
            redeem(self.db,code,"key")

    def test_agent_source_api_version_and_bearer(self):
        state=configured()
        state["diagnostics"]={"live":True,"route":"172.22.0.2 dev pmtest"}
        local=lambda *_:state
        auth=redeem(self.db,pairing_code(self.db)["code"],TEST_KEY)["token"]
        def req(src=PEER["remote"],dst=PEER["local"],token=auth,version=PROTOCOL,action="status"):
            return manage(self.db,local,src,dst,"Bearer "+token,{"protocol":version,"action":action,"data":{}})
        self.assertIn("version",req()["result"])
        for kwargs in ({"src":"192.168.9.2"},{"dst":"192.168.9.3"},{"token":"bad"},{"version":91},{"action":"peer"}):
            with self.subTest(kwargs=kwargs),self.assertRaises(Problem):req(**kwargs)
        state["peer"]["public_key"]="changed"
        with self.assertRaises(Problem):req()

    def test_cf_separate_password_totp_replay_and_session_expiry(self):
        set_password(self.db,PASSWORD)
        token,_=login(self.db,PASSWORD)
        sid=session(self.db,token)["id"]
        secret=cf_begin(self.db,sid)["secret"]
        data=dict(password="separate cf password",code=otp(secret,int(time.time())//30))
        with self.assertRaises(Problem):cf_unlock(self.db,sid,dict(data,password=PASSWORD),True)
        cf_unlock(self.db,sid,data,True)
        self.assertGreater(session(self.db,token)["cf_until"],time.time())
        with self.assertRaisesRegex(Problem,"already used"):cf_unlock(self.db,sid,data)
        with patch("shared.security.time.time",return_value=time.time()+9*3600),self.assertRaises(Problem):
            session(self.db,token)

    def test_backups_readable_and_private(self):
        self.db.set("sample",[1,2])
        path=Path(self.temp.name)/"backups"/self.db.backup()
        self.assertEqual(path.stat().st_mode & 0o777,0o600)
        with closing(sqlite3.connect(path)) as db:
            self.assertEqual(json.loads(db.execute("SELECT v FROM settings WHERE k='sample'").fetchone()[0]),[1,2])

    def test_core_cannot_access_cloud_data_before_unlock(self):
        app=Application("core",self.db,lambda *_:None)
        self.db.set("cf.config",{"token":"secret","zone":"example.org"})
        s={"id":"x","csrf":"x","cf_until":0}
        self.assertNotIn("config",app.state("Cloudflare",s))
        with self.assertRaises(Problem):app.action("cf.records",{},s)


class FakeSocket:
    def __init__(self,request):
        self.file=io.BytesIO(request)
        self.output=bytearray()
    def settimeout(self,value):pass
    def makefile(self,*args,**kwargs):return self.file
    def sendall(self,b):self.output.extend(b)


def http(handler,path,body=None,headers=None):
    raw=json.dumps(body).encode() if body is not None else b""
    h={"Host":"localhost","Content-Type":"application/json","Content-Length":str(len(raw)),**(headers or {})}
    header="\r\n".join(k+": "+v for k,v in h.items())
    sock=FakeSocket(f"{'POST' if body is not None else 'GET'} {path} HTTP/1.0\r\n{header}\r\n\r\n".encode()+raw)
    handler(sock,("127.0.0.1",3000),None)
    head,data=bytes(sock.output).split(b"\r\n\r\n",1)
    return int(head.split()[1]),head.decode(),data


class HttpTests(Files):
    def setUp(self):
        super().setUp()
        set_password(self.db,PASSWORD)
        def offline(*args):raise Problem("Disconnected",503)
        self.app=Application("core",self.db,offline)
        self.handler=make_handler(self.app)

    def test_auth_csrf_origin_logout_and_browser_redaction(self):
        self.assertEqual(http(self.handler,"/api/state")[0],401)
        self.assertEqual(http(self.handler,"/",headers={"Host":"untrusted.example"})[0],403)
        self.assertEqual(http(self.handler,"/api/login",{"password":PASSWORD})[0],403)
        h={"X-Portman":"1"}
        status,headers,data=http(self.handler,"/api/login",{"password":PASSWORD},h)
        self.assertEqual(status,200)
        cookie=next(x[12:].split(";")[0] for x in headers.splitlines() if x.startswith("Set-Cookie: "))
        self.assertIn("HttpOnly",headers)
        h["Cookie"]=cookie
        self.assertEqual(http(self.handler,"/api/state?page=Groups",headers=h)[0],200)
        mark={"action":"mark","data":{"id":"games","port":4568,"inventory_revision":0}}
        self.assertEqual(http(self.handler,"/api/action",mark,h)[0],403)
        h["X-CSRF-Token"]=json.loads(data)["csrf"]
        self.assertEqual(http(self.handler,"/api/action",mark,{**h,"Origin":"https://wrong.example"})[0],403)
        self.assertEqual(http(self.handler,"/api/action",mark,h)[0],200)
        self.assertEqual(http(self.handler,"/api/action",mark,h)[0],409)
        self.assertEqual(http(self.handler,"/api/action",{"action":"logout"},h)[0],200)
        self.assertEqual(http(self.handler,"/api/state",headers=h)[0],401)

    def test_static_assets_and_all_pages_offline(self):
        for path in ("/","/classic.css","/ui.js"):
            self.assertEqual(http(self.handler,path)[0],200)
        from shared.server import PAGES
        for role in PAGES:
            self.app.role=role
            for p in PAGES[role]:
                with self.subTest(role=role,p=p):
                    s=self.app.state(p,{"id":"s","csrf":"abc","cf_until":0})
                    self.assertEqual(s["page"],p)
                    self.assertNotIn("private_key",json.dumps(s))


class RecoveryTests(Files):
    def controller(self):
        obj=Controller.__new__(Controller)
        obj.path=Path(self.temp.name)
        obj.state=fresh()
        from unittest.mock import Mock
        obj.linux=Mock()
        return obj

    def test_apply_failure_restores_old_state(self):
        c=self.controller()
        old=copy.deepcopy(c.state)
        c.linux.install.side_effect=[Problem("kernel refused"),None]
        with self.assertRaisesRegex(Problem,"kernel refused"):c.apply(configured())
        self.assertEqual(c.load("network.json",None),old)
        self.assertFalse((c.path/"pending.json").exists())

    def test_double_failure_retains_journal_and_blocks_new_writes(self):
        c=self.controller()
        c.linux.install.side_effect=Problem("failure")
        with self.assertRaisesRegex(Problem,"rollback failed"):c.apply(configured())
        self.assertTrue((c.path/"pending.json").exists())
        with self.assertRaisesRegex(Problem,"pending"):c.apply(configured())
        c.linux.install.side_effect=None
        c.recover()
        self.assertEqual(c.state,fresh())

    def test_persistence_and_env_no_private_key(self):
        c=self.controller()
        c.apply(configured())
        text=(c.path/".env").read_text()
        self.assertIn("PORTMAN_WG_PUBLIC_KEY=",text)
        self.assertNotIn("PRIVATE",text)
        self.assertEqual(c.load("previous.json",None),fresh())
