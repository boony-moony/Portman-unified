import json
import os
import time
from pathlib import Path

from agent.transport import AgentClient
from core.cloud import Cloud, config
from core.inventory import change, default_groups, filtered, occupancy
from core.steam import SteamCoordinator
from shared import VERSION
from shared.common import Problem, read, require, save
from shared.security import cf_begin, cf_unlock, pairing_code


def attempt(fn):
    try:
        return fn(), ""
    except Problem as exc:
        return None,str(exc)


class Application:
    def __init__(self,role,db,local):
        self.role=role
        self.db=db
        self.local=local
        self.remote=AgentClient(db,local).request
        self.steam=SteamCoordinator(db,local,lambda *args:self.remote(*args))

    def inventory(self):
        path=Path(os.environ.get("PORTMAN_INVENTORY","/run/portman-discovery/inventory.json"))
        try:
            data=json.loads(path.read_text())
            error=data["error"] or ("Discovery snapshot is stale" if time.time()-data["at"]>60 else "")
            found=data["services"]
        except (OSError,ValueError,KeyError):
            found,error=[],"Discovery collector unavailable"
        filters=self.db.get("filters",{})
        return filtered(found,filters),filters,error

    def state(self,page,s):
        result={"role":self.role,"version":VERSION,"csrf":s["csrf"],"page":page}
        if page=="Logs":
            return dict(result,logs=self.db.logs())
        if page=="Cloudflare":
            cfg=self.db.get("cf.config",{})
            unlocked=s["cf_until"]>time.time()
            enabled=self.db.get("cf.enabled",True)
            result.update(enabled=enabled,enrolled=bool(self.db.get("cf.auth")),unlocked=unlocked and enabled)
            if unlocked and enabled:
                result.update(config={k:v for k,v in cfg.items() if k!="token"},configured=bool(cfg.get("token")),entries=self.db.get("cf.entries",[]))
                result["cf_health"]=self.db.get("cf.health")
            return result
        if page in ("Discoveries","Groups","Overview"):
            result["services"],result["filters"],result["discovery_error"]=self.inventory()
            result["groups"]=self.db.get("groups",default_groups())
            result["inventory_revision"]=self.db.get("inventory_revision",0)
        if page in ("Connections","Pairing","Terminal","System","Settings","Overview","Port forwarding","Firewall","Groups","Discoveries"):
            result["local"],result["local_error"]=attempt(lambda:self.local("status"))
        if self.role=="agent":
            p=(result.get("local") or {}).get("peer") or {}
            auth=self.db.get("agent.auth",{})
            result["paired"]=bool(auth and p.get("public_key")==auth["peer"])
        elif page in ("Overview","Groups","Connections","Firewall","Port forwarding","Settings"):
            result["agent"],result["agent_error"]=attempt(lambda:self.remote("status"))
            if page=="Firewall" and result["agent"]:
                result["kernel"],result["kernel_error"]=attempt(lambda:self.remote("firewall.inspect"))
            result["cf_configured"]=bool(self.db.get("cf.config",{}).get("token"))
            result["cf_enabled"]=self.db.get("cf.enabled",True)
            result["cf_health"]=self.db.get("cf.health")
            if page=="Settings":
                result["steam_pending"]=bool(self.db.get("steam.pending"))
            if "groups" in result:
                occupancy(result["groups"],result["services"],(result["agent"] or {}).get("rules",[]))
        return result

    def action(self,action,data,s):
        db=self.db
        if action=="logout":
            with db.transaction() as conn:
                conn.execute("DELETE FROM sessions WHERE id=?",(s["id"],))
            return {}
        if action=="backup":
            saved=db.backup()
            net,error=attempt(lambda:self.local("backup"))
            return {"message":"Database backup "+saved+(". Network backup "+net["file"] if net else ". Network backup failed: "+error)}
        if action=="peer":
            result=self.local("peer",data)
            if self.role=="agent":
                with db.transaction() as conn:
                    save(conn,"pair.code",{})
                    auth=read(conn,"agent.auth",{})
                    if auth.get("peer")!=data["public_key"]:
                        save(conn,"agent.auth",{})
            return result
        if action in ("inspect","rollback"):
            return self.local(action,data)
        if self.role=="agent":
            if action=="issue":
                return pairing_code(db)
            if action=="revoke":
                with db.transaction() as conn:
                    save(conn,"agent.auth",{})
                    save(conn,"pair.code",{})
                return {"message":"Core access revoked"}
            if action=="diagnostic":
                state=self.local("status")
                which=data["command"]
                require(which in ("tunnel","routes","firewall","version"),"Unknown diagnostic")
                if which=="firewall":
                    return {"output":self.local("firewall.inspect")}
                return {"output":{"tunnel":state["diagnostics"],"routes":state["diagnostics"]["route"],
                                  "firewall":state["firewall"],"version":VERSION}[which]}
            raise Problem("Unknown agent operation",404)
        if action in ("group.save","group.delete","mark","unmark","watch"):
            with db.transaction() as conn:
                revision=read(conn,"inventory_revision",0)
                require(data.get("inventory_revision")==revision,"Inventory preferences changed. Refresh and retry.",409)
                change(conn,action,data)
                save(conn,"inventory_revision",revision+1)
            return {}
        if action in ("pair","rule.save","rule.delete","firewall.save","firewall.delete"):
            return self.remote(action,data)
        if action=="steam":
            return self.steam.apply(data)
        if action=="steam.recover":
            self.steam.recover()
            return {"message":"Recovery completed"}
        if action=="steam.acknowledge":
            return self.steam.acknowledge()
        if action=="integration":
            from shared.common import flag
            enabled=flag(data["enabled"])
            with db.transaction() as conn:
                save(conn,"cf.enabled",enabled)
                if not enabled:
                    conn.execute("UPDATE sessions SET cf_until=0")
            return {}
        if action.startswith("cf."):
            require(db.get("cf.enabled",True),"Enable Cloudflare in Settings first",403)
        if action=="cf.begin":
            return cf_begin(db,s["id"])
        if action in ("cf.unlock","cf.enrol"):
            return cf_unlock(db,s["id"],data,action=="cf.enrol")
        if action=="cf.lock":
            with db.transaction() as conn:
                conn.execute("UPDATE sessions SET cf_until=0 WHERE id=?",(s["id"],))
            return {}
        if action.startswith("cf."):
            require(s["cf_until"]>time.time(),"Unlock Cloudflare again",403)
            if action=="cf.config":
                config(db,data)
                db.set("cf.health",None)
                return {}
            cloud=Cloud(db,self.remote)
            if action=="cf.verify":
                try:
                    cloud.api.call("GET",cloud.api.zone+"?page=1&per_page=1")
                    if cloud.path:
                        cloud.route_config()
                except Problem:
                    db.set("cf.health",{"at":int(time.time()),"ok":False})
                    raise
                db.set("cf.health",{"at":int(time.time()),"ok":True})
                return {"message":"Cloudflare accepted the configured read permissions"}
            if action=="cf.records":
                return {"records":cloud.records()}
            if action=="cf.routes":
                cfg,version=cloud.route_config()
                return {"routes":cfg.get("ingress",[]),"version":version}
            if action=="cf.create":
                return cloud.create(data)
            if action=="cf.delete":
                return cloud.delete(data)
        raise Problem("Unknown operation",404)
