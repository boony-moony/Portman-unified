import hmac
import http.client
import json
import os
import time

from shared import PROTOCOL, VERSION
from shared.common import Problem, digest, require
from shared.security import redeem

MACHINE_PORT = 49172
REMOTE_ACTIONS = {"status","steam","rule.save","rule.claim","rule.delete","firewall.save","firewall.delete","firewall.inspect"}
MAX_RESPONSE = 2_000_000


def tunnel(status):
    p=status["peer"]
    require(p,"Configure the tunnel first",409)
    diag=status["diagnostics"]
    route=diag["route"].split()
    require("dev" in route and route[route.index("dev")+1]==p["interface"] and diag["live"],
            "Agent traffic has no verified WireGuard route",503)
    return p


class AgentClient:
    def __init__(self,db,local):
        self.db=db
        self.local=local

    def request(self,action,data=None):
        p=tunnel(self.local("status"))
        auth=self.db.get("remote.auth",{})
        if action!="pair":
            require(auth.get("peer")==p["public_key"],"Pair the VPS agent to continue",403)
        conn=http.client.HTTPConnection(p["remote"],MACHINE_PORT,timeout=4 if action=="status" else 50,source_address=(p["local"],0))
        try:
            conn.request("POST","/manage",json.dumps({"protocol":PROTOCOL,"action":action,"data":data or {}}),
                         {"Content-Type":"application/json","Authorization":"Bearer "+auth.get("token","")})
            response=conn.getresponse()
            raw=response.read(MAX_RESPONSE+1)
            require(len(raw)<=MAX_RESPONSE,"Agent response too large",502)
            reply=json.loads(raw)
            require(response.status==200,reply.get("error","Agent rejected the request"),response.status)
            require(reply["protocol"]==PROTOCOL,"Incompatible agent API version",409)
            result=reply["result"]
            if action=="pair":
                self.db.set("remote.auth",dict(token=result["token"],peer=p["public_key"]))
                return {"message":"Agent paired"}
            return result
        except (OSError,http.client.HTTPException,ValueError) as exc:
            raise Problem("Agent unreachable over WireGuard. Check the tunnel and agent listener.",503) from exc
        finally:
            conn.close()


def manage(db,local,origin,destination,authorization,req):
    status=local("status")
    p=tunnel(status)
    require(origin==p["remote"] and destination==p["local"],"Management requires the configured tunnel peer",403)
    require(req.get("protocol")==PROTOCOL,"Incompatible Core API version",409)
    action=req["action"]
    if action=="pair":
        result=redeem(db,req["data"]["code"],p["public_key"])
    else:
        auth=db.get("agent.auth",{})
        require(auth.get("peer")==p["public_key"] and authorization.startswith("Bearer ") and
                hmac.compare_digest(digest(authorization[7:]),auth["hash"]),"Agent authentication required",403)
        require(action in REMOTE_ACTIONS,"Operation unavailable to Core",403)
        result=dict(status,version=VERSION) if action=="status" else local(action,req["data"])
    if action not in ("status","firewall.inspect"):
        db.audit("Core · "+action,"Applied")
    return {"protocol":PROTOCOL,"result":result}
