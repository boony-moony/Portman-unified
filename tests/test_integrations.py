import copy
import unittest
from unittest.mock import patch

from core.cloud import API, Cloud, config, in_zone
from core.steam import SteamCoordinator
from shared.common import Problem
from shared.model import update
from tests.test_application import Files, configured


class Provider:
    def __init__(self,config):
        self.config=config
        self.zone="/zone/records"
        self.dns={}
        self.calls=[]
        self.fail_create=None
        self.version=4
        self.ingress={"ingress":[{"hostname":"other.example.org","service":"http://old:80","originRequest":{"noTLSVerify":True}},
                                 {"hostname":"*.example.org","service":"http://fallback:80"},{"service":"http_status:404"}],
                      "warp-routing":{"enabled":True}}
        self.serial=0

    def records(self,**filters):
        return [copy.deepcopy(r) for r in self.dns.values() if all(r[k]==v for k,v in filters.items())]

    def call(self,method,path,body=None):
        self.calls.append((method,path,copy.deepcopy(body)))
        if path.endswith("/configurations"):
            if method=="GET":
                return {"result":{"config":copy.deepcopy(self.ingress),"version":self.version}}
            self.ingress=copy.deepcopy(body["config"])
            self.version+=1
            return {"result":{}}
        if method=="DELETE":
            del self.dns[path.rsplit("/",1)[1]]
            return {"result":{}}
        if method=="POST":
            if body["type"]==self.fail_create:
                raise Problem("Provider refused resource")
            self.serial+=1
            item=dict(body,id=str(self.serial))
            self.dns[item["id"]]=item
            return {"result":item}
        raise AssertionError((method,path))


class CloudTests(Files):
    def setUp(self):
        super().setUp()
        self.cfg={"zone":"example.org","zone_id":"a"*32,"account_id":"b"*32,"tunnel_id":"12345678-1234-1234-1234-123456789abc","token":"local-test-token"}
        config(self.db,self.cfg)
        self.provider=Provider(self.cfg)
        self.api_patch=patch("core.cloud.API",return_value=self.provider)
        self.api_patch.start()
        self.addCleanup(self.api_patch.stop)
        self.network=configured()
        def remote(action,data=None):
            if action=="status":
                return copy.deepcopy(self.network)
            self.network=update(copy.deepcopy(self.network),action,data,"agent")
            return {"revision":self.network["revision"]}
        self.remote=remote
        self.data=dict(label="Example",kind="a",host="game.example.org",ip="198.51.100.1")
    def cloud(self):return Cloud(self.db,self.remote)
    def entries(self):return self.db.get("cf.entries")

    def test_minecraft_and_geyser_create_correct_transports(self):
        self.cloud().create(dict(self.data,kind="minecraft",srv_target="node.example.org",public=4900,udp=True,geyser=4901,
                                 forward=True,destination="172.22.0.2",target=6000))
        self.assertEqual(len(self.provider.dns),5)
        self.assertEqual([(r["protocol"],r["public"],r["target"]) for r in self.network["rules"]],
                         [("tcp",4900,6000),("udp",4900,6000),("udp",4901,4901)])
        ident=self.entries()[0]["id"]
        self.cloud().delete({"id":ident,"scope":"dns"})
        self.assertEqual(len(self.network["rules"]),3)
        self.assertEqual(self.provider.dns,{})
        self.cloud().delete({"id":ident,"scope":"forward"})
        self.assertEqual(self.entries(),[])
        self.assertEqual(self.network["rules"],[])

    def test_preexisting_record_never_claimed(self):
        self.provider.dns["existing"]=dict(id="existing",name=self.data["host"],type="A",content=self.data["ip"],proxied=False)
        self.cloud().create(self.data)
        self.cloud().delete({"id":self.entries()[0]["id"],"scope":"both"})
        self.assertEqual(list(self.provider.dns),["existing"])

    def test_shared_owned_record_lives_until_last_entry_is_removed(self):
        for label in ("First","Second"):
            self.cloud().create(dict(self.data,label=label))
        first,second=self.entries()
        self.assertEqual(len(self.provider.dns),1)
        self.cloud().delete({"id":first["id"],"scope":"dns"})
        self.assertEqual(len(self.provider.dns),1)
        self.cloud().delete({"id":second["id"],"scope":"dns"})
        self.assertFalse(self.provider.dns)

    def test_external_reference_is_preserved(self):
        self.cloud().create(self.data)
        self.provider.dns["other"]={"id":"other","name":"other.example.org","type":"CNAME","content":self.data["host"]}
        result=self.cloud().delete({"id":self.entries()[0]["id"],"scope":"dns"})
        self.assertIn("Retained shared",result["message"])
        self.assertEqual(len(self.provider.dns),2)

    def test_failed_and_modified_records_remain_inspectable(self):
        self.provider.fail_create="SRV"
        with self.assertRaisesRegex(Problem,"Partial operation"):
            self.cloud().create(dict(self.data,kind="minecraft",public=4300))
        entry=self.entries()[0]
        self.assertTrue(entry["error"])
        self.provider.dns["1"]["content"]="198.51.100.2"
        with self.assertRaisesRegex(Problem,"ownership or contents"):
            self.cloud().delete({"id":entry["id"],"scope":"both"})
        self.assertIn("1",self.provider.dns)
        self.assertEqual(len(self.entries()[0]["resources"]),1)

    def test_forward_drift_blocks_deletion(self):
        self.cloud().create(dict(self.data,public=4600,target=4800,forward=True,destination="172.22.0.2"))
        self.network["rules"][0]["label"]="Repurposed"
        with self.assertRaisesRegex(Problem,"changed outside"):
            self.cloud().delete({"id":self.entries()[0]["id"],"scope":"forward"})
        self.assertEqual(len(self.network["rules"]),1)

    def test_tunnel_ingress_and_catch_all_preserved(self):
        old=copy.deepcopy(self.provider.ingress)
        self.cloud().create(dict(self.data,kind="tunnel",service="https://internal:8443"))
        routes=self.provider.ingress["ingress"]
        self.assertEqual(routes[0],old["ingress"][0])
        self.assertEqual(routes[1]["hostname"],self.data["host"])
        self.assertEqual(routes[-1],{"service":"http_status:404"})
        self.assertTrue(self.provider.dns["1"]["proxied"])
        self.cloud().delete({"id":self.entries()[0]["id"],"scope":"both"})
        self.assertEqual(self.provider.ingress,old)

    def test_tunnel_drift_rejected(self):
        self.cloud().create(dict(self.data,kind="tunnel",service="https://internal:8443"))
        self.provider.ingress["ingress"][1]["service"]="http://replacement:88"
        with self.assertRaisesRegex(Problem,"changed outside"):
            self.cloud().delete({"id":self.entries()[0]["id"],"scope":"both"})
        self.assertIn("replacement",self.provider.ingress["ingress"][1]["service"])
        self.assertTrue(self.provider.dns["1"]["proxied"])

    def test_scope_and_duplicate_submission(self):
        self.cloud().create(dict(self.data,operation="3"*32))
        with self.assertRaisesRegex(Problem,"already"):
            self.cloud().create(dict(self.data,operation="3"*32))
        with self.assertRaisesRegex(Problem,"scope"):config(self.db,dict(self.cfg,zone="other.example.org"))
        with self.assertRaises(Problem):in_zone("example.org.bad.example","example.org")

    def test_zone_listing_fetches_all_pages(self):
        # Exercise the real provider pagination method with a three-page result.
        api=object.__new__(API)
        api.zone="/zone/records"
        queries=[]
        def call(method,path):
            from urllib.parse import urlsplit,parse_qs
            params=parse_qs(urlsplit(path).query)
            queries.append(params)
            return {"result":[params["page"][0]],"result_info":{"total_pages":3}}
        api.call=call
        self.assertEqual(api.records(name="test.example.org"),["1","2","3"])
        self.assertTrue(all(q["name"]==["test.example.org"] for q in queries))


class SteamTests(Files):
    def setUp(self):
        super().setUp()
        self.hosts={"home":configured(),"vps":configured()}
        def op(host,action,data=None):
            if action=="status":return copy.deepcopy(self.hosts[host])
            self.hosts[host]=update(copy.deepcopy(self.hosts[host]),action,data,"agent" if host=="vps" else "core")
            return {"revision":self.hosts[host]["revision"]}
        self.co=SteamCoordinator(self.db,lambda *args:op("home",*args),lambda *args:op("vps",*args))
        self.data=dict(enabled=True,cidr="172.28.0.0/24",table=32458,local_revision=1,revision=1,interface="pmtest")
    def test_two_host_success(self):
        self.co.apply(self.data)
        self.assertEqual(self.hosts["home"]["steam"],self.hosts["vps"]["steam"])
        self.assertIsNone(self.db.get("steam.pending"))
    def test_second_host_failure_compensates_first(self):
        local=self.co.local
        def fail(action,*args):
            if action=="steam":raise Problem("Cannot install source route")
            return local(action,*args)
        self.co.local=fail
        with self.assertRaisesRegex(Problem,"source route"):
            self.co.apply(self.data)
        self.assertFalse(self.hosts["vps"]["steam"]["enabled"])
        self.assertIsNone(self.db.get("steam.pending"))
    def test_interrupted_apply_recovers_from_disk(self):
        local=self.co.local
        def lost(action,*args):
            if action=="steam":raise SystemExit()
            return local(action,*args)
        self.co.local=lost
        with self.assertRaises(SystemExit):self.co.apply(self.data)
        self.co.local=local
        self.assertTrue(self.db.get("steam.pending"))
        self.co.recover()
        self.assertFalse(self.hosts["vps"]["steam"]["enabled"])
    def test_later_edit_survives_recovery(self):
        original=self.co.local
        def die(action,*args):
            if action=="steam":raise SystemExit()
            return original(action,*args)
        self.co.local=die
        with self.assertRaises(SystemExit):self.co.apply(self.data)
        self.co.local=original
        self.hosts["vps"]["revision"]+=1
        with self.assertRaisesRegex(Problem,"newer settings"):self.co.recover()
        self.assertTrue(self.hosts["vps"]["steam"]["enabled"])
