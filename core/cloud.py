"""Cloudflare resources are tracked by exact IDs and server-side ownership markers."""
import fnmatch
import json
import re
import urllib.error
import urllib.parse
import urllib.request

from shared.common import Problem, domain, ipv4, name, port, require
from shared.model import identifier, rule


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args):
        return None


class API:
    def __init__(self,config):
        self.config=config
        self.zone="/zones/"+config["zone_id"]+"/dns_records"

    def call(self,method,path,body=None):
        req=urllib.request.Request("https://api.cloudflare.com/client/v4"+path,
              data=json.dumps(body).encode() if body is not None else None,method=method,
              headers={"Authorization":"Bearer "+self.config["token"],"Content-Type":"application/json"})
        try:
            with urllib.request.build_opener(NoRedirect()).open(req,timeout=12) as resp:
                raw=resp.read(8_000_001)
                require(len(raw)<=8_000_000,"Cloudflare response too large",502)
                out=json.loads(raw)
        except urllib.error.HTTPError as exc:
            try:
                errors=json.loads(exc.read(8192)).get("errors",[])
            except ValueError:
                errors=[]
            raise Problem("Cloudflare: "+", ".join(str(x.get("message","request failed"))[:220] for x in errors or [{}]),exc.code) from exc
        except (OSError,ValueError) as exc:
            raise Problem("Cloudflare request failed. Refresh to confirm any remote changes.",502) from exc
        require(out.get("success"),"Cloudflare rejected the request",502)
        return out

    def records(self,**filters):
        found=[]
        page=1
        while True:
            query=urllib.parse.urlencode(dict(filters,page=page,per_page=100))
            response=self.call("GET",self.zone+"?"+query)
            found+=response["result"]
            info=response.get("result_info",{})
            if page >= info.get("total_pages",page if len(response["result"])<100 else page+1):
                return found
            page+=1


def config(db,data):
    prev=db.get("cf.config",{})
    value={"token":str(data.get("token") or prev.get("token","")).strip(),"zone":domain(data["zone"])}
    require(value["token"] and len(value["token"])<=512,"Enter a Cloudflare token")
    for field in ("zone_id","account_id","tunnel_id"):
        v=str(data.get(field,"")).strip().lower()
        if field=="zone_id" or v:
            regex=r"[0-9a-f]{32}" if field!="tunnel_id" else r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
            require(re.fullmatch(regex,v),"Invalid "+field.replace("_"," "))
        value[field]=v
    require(bool(value["account_id"])==bool(value["tunnel_id"]),"Configure both account and tunnel IDs")
    if db.get("cf.entries",[]):
        require(all(prev.get(k)==value[k] for k in ("zone_id","zone","account_id","tunnel_id")),"Remove tracked entries before changing Cloudflare scope")
    db.set("cf.config",value)


def in_zone(value,zone):
    host=domain(value)
    require(host==zone or host.endswith("."+zone),"Hostname is outside the configured zone")
    return host


def same_record(a,b):
    if a.get("name","").rstrip(".").lower()!=b["name"] or a.get("type")!=b["type"]:
        return False
    if b["type"]=="SRV":
        return all(str(a.get("data",{}).get(k,"")).rstrip(".").lower()==str(v) for k,v in b["data"].items())
    return a.get("content","").rstrip(".").lower()==b["content"] and bool(a.get("proxied"))==bool(b.get("proxied"))


class Cloud:
    def __init__(self,db,remote):
        self.db=db
        self.remote=remote
        cfg=db.get("cf.config",{})
        require(cfg.get("token"),"Configure the API token and zone first")
        self.api=API(cfg)
        self.zone=cfg["zone"]
        self.path=f"/accounts/{cfg['account_id']}/cfd_tunnel/{cfg['tunnel_id']}/configurations" if cfg["tunnel_id"] else ""
        self.entries=db.get("cf.entries",[])

    def persist(self):
        self.db.set("cf.entries",self.entries)

    def records(self):
        return [{k:r.get(k) for k in ("type","name","content","proxied","data")} for r in self.api.records()]

    def route_config(self):
        require(self.path,"Configure a remotely managed tunnel and account first")
        result=self.api.call("GET",self.path)["result"]
        return result.get("config") or {}, result.get("version")

    def route_change(self,spec,remove):
        old,version=self.route_config()
        ingress=list(old.get("ingress") or [])
        require(ingress and not ingress[-1].get("hostname") and not ingress[-1].get("path"),"Configure a terminal catch-all rule in Cloudflare first")
        matches=[r for r in ingress if r.get("hostname","").lower()==spec["hostname"]]
        if remove:
            if not matches:
                return
            require(matches==[spec],"Tunnel route changed outside Portman. Inspect it before deletion.",409)
            ingress.remove(spec)
        else:
            require(not matches,"A tunnel route already uses this hostname",409)
            # Place exact hosts before an earlier wildcard that would otherwise shadow them.
            index=next((i for i,r in enumerate(ingress) if not r.get("hostname") or
                        fnmatch.fnmatchcase(spec["hostname"],r["hostname"].lower())),len(ingress)-1)
            ingress.insert(index,spec)
        current,v=self.route_config()
        require(current==old and v==version,"Tunnel configuration changed. Retry.",409)
        next_config=dict(old,ingress=ingress)
        self.api.call("PUT",self.path,{"config":next_config})

    def create(self,data):
        host=in_zone(data["host"],self.zone)
        kind=data["kind"]
        require(kind in ("a","minecraft","tunnel"),"Choose a supported entry type")
        operation=data.get("operation") or identifier()
        require(isinstance(operation,str) and re.fullmatch(r"[0-9a-f]{32}",operation),"Invalid operation ID")
        existing=next((e for e in self.entries if e["id"]==operation),None)
        require(not existing,"This operation already has a saved entry. Inspect its results before retrying.",409)
        entry={"id":operation,"label":name(data["label"]),"host":host,"kind":kind,"resources":[]}
        specs=[]
        forwards=[]
        route=None
        if kind=="tunnel":
            require(self.path,"Configure a tunnel first")
            service=data["service"]
            url=urllib.parse.urlsplit(service)
            require(url.scheme in ("http","https") and url.hostname and not url.username and not url.password and not url.fragment and not url.query and url.path in ("","/"),"Enter an HTTP(S) origin")
            route={"hostname":host,"service":service}
            cfg,_=self.route_config()
            ingress=cfg.get("ingress") or []
            require(ingress and not ingress[-1].get("hostname") and not ingress[-1].get("path"),"Configure a terminal catch-all rule in Cloudflare first")
            require(not any(r.get("hostname","").lower()==host for r in ingress),"A tunnel route already uses this hostname",409)
            specs.append({"type":"CNAME","name":host,"content":self.api.config["tunnel_id"]+".cfargotunnel.com","proxied":True})
        else:
            ip=ipv4(data["ip"])
            target=in_zone(data.get("srv_target") or host,self.zone)
            for h in dict.fromkeys([host,target] if kind=="minecraft" else [host]):
                specs.append({"type":"A","name":h,"content":ip,"proxied":False})
            if kind=="minecraft":
                game=port(data["public"])
                pairs=[("tcp",game)]
                if data.get("udp"):
                    pairs.append(("udp",game))
                if data.get("geyser"):
                    pairs.append(("udp",port(data["geyser"])))
                for transport,n in dict.fromkeys(pairs):
                    specs.append({"type":"SRV","name":f"_minecraft._{transport}.{host}","data":{"port":n,"target":target,"weight":5,"priority":0}})
                    if data.get("forward"):
                        forwards.append(rule(dict(label=entry["label"],public=n,protocol=transport,destination=data["destination"],
                                                  target=(data.get("target") or n) if n==game else n,domain=host)))
            elif data.get("forward"):
                forwards.append(rule(dict(label=entry["label"],public=data["public"],protocol=data.get("protocol","tcp"),
                                          destination=data["destination"],target=data["target"],domain=host)))
        self.entries.append(entry)
        self.persist()
        try:
            for spec in specs:
                existing_records=self.api.records(name=spec["name"],type=spec["type"])
                if spec["type"] in ("A","CNAME"):
                    require(all(same_record(r,spec) for r in existing_records),"DNS hostname already points to another destination",409)
                matching=next((r for r in existing_records if same_record(r,spec)),None)
                if matching:
                    marker=next((v["marker"] for e in self.entries for v in e["resources"] if v["kind"]=="dns" and
                                 v.get("id")==matching["id"] and v.get("marker") and v["marker"]==matching.get("comment")),None)
                    entry["resources"].append(dict(kind="dns",id=matching["id"],spec=spec,marker=marker))
                else:
                    marker="portman-"+identifier()
                    resource=dict(kind="dns",spec=spec,marker=marker,id=None)
                    entry["resources"].append(resource)
                    self.persist()
                    created=self.api.call("POST",self.api.zone,dict(spec,comment=marker,ttl=1))["result"]
                    resource["id"]=created["id"]
                self.persist()
            if route:
                resource=dict(kind="route",spec=route,confirmed=False)
                entry["resources"].append(resource)
                self.persist()
                self.route_change(route,False)
                resource["confirmed"]=True
                self.persist()
            for spec in forwards:
                status=self.remote("status")
                resource=dict(kind="forward",id=identifier(),spec=spec)
                entry["resources"].append(resource)
                self.persist()
                self.remote("rule.claim",dict(spec,id=resource["id"],revision=status["revision"]))
        except Problem as exc:
            entry["error"]=str(exc)
            self.persist()
            raise Problem(f"Partial operation for {host}: {exc}. Review the saved entry.",409) from exc
        return {"message":"Created "+host}

    def delete(self,data):
        entry=next((e for e in self.entries if e["id"]==data["id"]),None)
        require(entry,"Saved entry not found",404)
        scope=data["scope"]
        require(scope in ("dns","forward","both"),"Invalid deletion scope")
        errors=[]
        kept=[]
        for resource in list(reversed(entry["resources"])):
            kind=resource["kind"]
            if scope!="both" and ("forward" if kind=="forward" else "dns")!=scope:
                continue
            try:
                if kind=="route":
                    if resource.get("confirmed"):
                        self.route_change(resource["spec"],True)
                    else:
                        cfg,_=self.route_config()
                        require(resource["spec"] not in cfg.get("ingress",[]),"Route creation was unconfirmed. Verify its ownership in Cloudflare before removing it.",409)
                if kind=="dns" and resource["marker"]:
                    others=[v for e in self.entries if e!=entry for v in e["resources"] if v.get("marker")==resource["marker"]]
                    if not others:
                        records=self.api.records(name=resource["spec"]["name"],type=resource["spec"]["type"])
                        found=next((r for r in records if (r["id"]==resource["id"] if resource["id"] else r.get("comment")==resource["marker"])),None)
                        if found:
                            require(same_record(found,resource["spec"]) and found.get("comment")==resource["marker"],"DNS record ownership or contents changed",409)
                            hostname=found["name"].rstrip(".").lower()
                            shared=(found["type"] in ("A","CNAME") and any(
                                str((r.get("data") or {}).get("target") if r["type"]=="SRV" else r.get("content","")).rstrip(".").lower()==hostname
                                for r in self.api.records() if r["id"]!=found["id"] and r["type"] in ("CNAME","SRV","MX","NS")))
                            if shared:
                                kept.append(hostname)
                            else:
                                self.api.call("DELETE",self.api.zone+"/"+found["id"])
                if kind=="forward":
                    status=self.remote("status")
                    found=next((r for r in status["rules"] if r["id"]==resource["id"]),None)
                    if found:
                        require(all(found.get(k)==v for k,v in resource["spec"].items()),"Forwarding rule changed outside this entry",409)
                        self.remote("rule.delete",{"id":found["id"],"revision":status["revision"]})
                entry["resources"].remove(resource)
                self.persist()
            except Problem as exc:
                errors.append(str(exc))
                if kind=="route":
                    break  # A changed or uncertain published route may still require its proxied CNAME.
        if not entry["resources"]:
            self.entries.remove(entry)
        elif errors:
            entry["error"]=" · ".join(errors)
        self.persist()
        require(not errors,"Partial deletion: "+" · ".join(errors),409)
        return {"message":"Removed selected resources"+(". Retained shared DNS: "+", ".join(kept) if kept else "")}
