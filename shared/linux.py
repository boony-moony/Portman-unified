"""Small Linux networking backend. All commands use fixed executables and argument vectors."""
import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
from pathlib import Path

from shared.common import Problem, iface, require
from shared.model import protocols


def run(*args, stdin=None, optional=False):
    try:
        p = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=12,
                           env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"})
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Problem(f"{args[0]} unavailable or timed out",503) from exc
    if p.returncode and not optional:
        # Commands may include transient secrets on stdin. Never log stdin or echo it to the client.
        msg = [] if args[0]=="wg" and ("private-key" in args or stdin is not None) else p.stderr.strip().splitlines()
        raise Problem(f"{args[0]} failed: {(msg[-1] if msg else 'non-zero exit')[:180]}",409)
    return p.stdout.strip() if p.returncode == 0 else None


CHAINS = {"nat":{"PREROUTING":"PMU_PRE","POSTROUTING":"PMU_NAT"},
          "filter":{"FORWARD":"PMU_FWD","INPUT":"PMU_IN"}}


def specifications(state, role):
    chains = {c:[] for t in CHAINS.values() for c in t.values()}
    p = state["peer"]
    if not p:
        return chains
    wg, wan = p["interface"],p["wan"]
    if role == "agent":
        # Linux accepts local IPs on other interfaces as well. Bind management access to the
        # actual tunnel ingress before the host's broader input policy can accept a packet.
        chains["PMU_IN"].extend([
            f"-i {wg} -s {p['remote']} -d {p['local']} -p tcp --dport 49172 -j ACCEPT",
            f"-d {p['local']} -p tcp --dport 49172 -j DROP",
        ])
        for r in state["rules"]:
            if not r["enabled"]:
                continue
            for proto in protocols(r["protocol"]):
                match = f"-p {proto} --dport {r['public']}"
                target = f"-d {r['destination']} -p {proto} --dport {r['target']}"
                original = f"-m conntrack --ctstate DNAT --ctdir ORIGINAL --ctorigdstport {r['public']}"
                chains["PMU_PRE"].append(f"-i {wan} -m addrtype --dst-type LOCAL {match} -j DNAT --to-destination {r['destination']}:{r['target']}")
                chains["PMU_FWD"].append(f"-i {wan} -o {wg} {target} {original} -j ACCEPT")
                chains["PMU_FWD"].append(f"-i {wg} -o {wan} -s {r['destination']} -p {proto} --sport {r['target']} -m conntrack --ctstate ESTABLISHED --ctdir REPLY --ctorigdstport {r['public']} -j ACCEPT")
                chains["PMU_NAT"].append(f"-o {wg} {target} {original} -j MASQUERADE")
        for r in state["firewall"]:
            for proto in protocols(r["protocol"]):
                action = "DROP" if r["action"] == "drop" else "ACCEPT"
                chains["PMU_IN"].append(f"-i {wan} -s {r['source']} -p {proto} --dport {r['public']} -j {action}")
    if state["steam"]["enabled"]:
        cidr = state["steam"]["cidr"]
        if role == "agent":
            chains["PMU_NAT"].append(f"-s {cidr} -o {wan} -j MASQUERADE")
            out, back = f"-i {wg} -o {wan}", f"-i {wan} -o {wg}"
        else:
            chains["PMU_NAT"].append(f"-s {cidr} -o {wg} -j ACCEPT")
            out, back = f"-o {wg}", f"-i {wg}"
        chains["PMU_FWD"].extend([f"{out} -s {cidr} -j ACCEPT",f"{back} -d {cidr} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"])
    return chains


def render_table(table, saved, desired, marker):
    lines = [f"*{table}"]
    for base, chain in CHAINS[table].items():
        anchor = f"-m comment --comment {marker} -j {chain}"
        exists = any(line.startswith(f":{chain} ") for line in saved.splitlines())
        anchors = [shlex.split(line)[2:] for line in saved.splitlines() if line.startswith(f"-A {base} ")]
        owned = shlex.split(anchor) in anchors
        require(exists == owned, "Reserved firewall chain has an unknown owner",409)
        if not desired[chain] and not exists:
            continue
        if not exists:
            lines.extend([f"-N {chain}",f"-I {base} 1 {anchor}"])
        else:
            lines.append(f"-F {chain}")
        lines.extend(f"-A {chain} {spec}" for spec in desired[chain])
        if not desired[chain]:
            lines.extend([f"-D {base} {anchor}",f"-X {chain}"])
    return "\n".join(lines+["COMMIT",""]) if len(lines)>1 else ""


def conflicts(state, saved, listeners):
    """Conservative checks for competing DNAT/REDIRECT rules, including Docker chains."""
    for r in state["rules"]:
        if not r["enabled"]:
            continue
        for proto in protocols(r["protocol"]):
            for line in listeners.splitlines():
                cols = line.split()
                if len(cols)>=5 and cols[0].startswith(proto) and cols[4].rsplit(":",1)[-1] == str(r["public"]):
                    raise Problem(f"{proto.upper()} port {r['public']} has a VPS listener",409)
            for line in saved.splitlines():
                if not line.startswith("-A ") or line.split()[1] in CHAINS["nat"].values():
                    continue
                words = shlex.split(line)
                if not ("DNAT" in words or "REDIRECT" in words):
                    continue
                if "-p" in words and words[words.index("-p")+1] != proto:
                    continue
                matches = next((words[words.index(k)+1] for k in ("--dport","--dports","--destination-port","--ports") if k in words), None)
                if matches and "!" not in words:
                    parts = [x.split(":") for x in matches.split(",")]
                    if all(all(v.isdigit() for v in x) for x in parts) and not any(int(x[0])<=r["public"]<=int(x[-1]) for x in parts):
                        continue
                raise Problem(f"An unmanaged NAT rule may already claim {proto.upper()} port {r['public']}",409)


def check_native_nat(ruleset,iptables_nft):
    """Native nftables assignments cannot be safely inferred from an iptables-save dump."""
    for item in ruleset.get("nftables",[]):
        rule=item.get("rule",{})
        if rule.get("family") not in ("inet","ip"):
            continue
        if iptables_nft and rule.get("family")=="ip" and rule.get("table")=="nat":
            continue
        if any("dnat" in expr or "redirect" in expr for expr in rule.get("expr",[])):
            raise Problem("Native nftables NAT overlaps the scope of the iptables backend. Review the host's NAT backend before enabling forwarding.",409)


class Linux:
    def __init__(self, directory, role, owner):
        self.directory = Path(directory)
        self.role = role
        self.owner = "portman-" + owner

    def links(self):
        return json.loads(run("ip","-j","-d","link","show"))

    def routes(self, state):
        p = state["peer"]
        if not p:
            return []
        routes = [p["remote"]+"/32"]
        if self.role=="agent":
            routes += [s.strip() for s in p["networks"].split(",") if s.strip()]
            if state["steam"]["enabled"]:
                routes.append(state["steam"]["cidr"])
        return sorted(set(routes))

    def check(self, state, previous=None):
        p = state["peer"]
        links = self.links()
        link = next((x for x in links if p and x["ifname"]==p["interface"]),None)
        if link:
            require(link.get("ifalias")==self.owner and link.get("linkinfo",{}).get("info_kind")=="wireguard",
                    "An existing interface already uses this name. Choose a new name.",409)
        if p:
            others = [x for x in json.loads(run("ip","-j","-4","addr")) if x["ifname"]!=p["interface"]]
            require(not any(a.get("local")==p["local"] for x in others for a in x.get("addr_info",[])), "Tunnel address already in use",409)
            if self.role=="agent":
                require(any(x["ifname"]==p["wan"] for x in links),"WAN interface does not exist")
            sockets = run("ss","-H","-lnut")
            actual_port = run("wg","show",p["interface"],"listen-port") if link else ""
            if actual_port!=str(p["listen"]):
                require(not any(len(c)>=5 and c[0]=="udp" and c[4].rsplit(":",1)[-1]==str(p["listen"]) for c in map(str.split,sockets.splitlines())), "WireGuard UDP port is in use",409)
            enabled=[r for r in state["rules"] if r["enabled"]]
            if enabled or state["steam"]["enabled"]:
                require(Path("/proc/sys/net/ipv4/ip_forward").read_text().strip()=="1","Enable IPv4 forwarding in the host namespace first")
            for route in self.routes(state):
                network=ipaddress.IPv4Network(route)
                for row in json.loads(run("ip","-j","-4","route","show","table","main")):
                    dst=row.get("dst","default")
                    if dst=="default" or row.get("dev")==p["interface"] and str(row.get("protocol"))=="242":
                        continue
                    require(not network.overlaps(ipaddress.IPv4Network(dst,strict=False)),f"Peer route {route} overlaps an existing route",409)
            if self.role=="agent":
                previous_rules=(previous or {}).get("rules",[]) if (previous or {}).get("peer")==p else []
                changed=[r for r in enabled if r not in previous_rules]
                conflicts({"rules":changed},run("iptables-save","-t","nat"),sockets)
                if changed and shutil.which("nft"):
                    check_native_nat(json.loads(run("nft","-j","list","ruleset")),"nf_tables" in run("iptables","--version"))
        if self.role=="core" and state["steam"]["enabled"]:
            steam=state["steam"]
            game=ipaddress.IPv4Network(steam["cidr"])
            main=json.loads(run("ip","-j","-4","route","show","table","main"))
            uplinks={r.get("dev") for r in main if r.get("dst")=="default"}
            for row in main:
                dst=row.get("dst","default")
                if dst!="default" and row.get("dev") in uplinks:
                    require(not game.overlaps(ipaddress.IPv4Network(dst,strict=False)),
                            "The game source subnet overlaps a NAS uplink. Select a dedicated game network.",409)
            lines=run("ip","-4","rule","show")
            prior=self.directory/"policy.json"
            previous=json.loads(prior.read_text()) if prior.exists() else None
            for line in lines.splitlines():
                if line.startswith("21987:") or re.search(rf"lookup {steam['table']}(?:\s|$)",line):
                    require(previous and line.startswith("21987:") and line.split()[1:5]==["from",previous[0],"lookup",str(previous[1])],
                            "Steam policy priority or table already in use",409)
            rows=self.table_routes(steam["table"])
            require(all(x.get("dev")==p["interface"] and x.get("dst")=="default" and str(x.get("protocol"))=="242" and
                        previous and previous[1]==steam["table"] for x in rows),"Steam routing table is occupied",409)
        self.firewall(state, dry=True)

    def table_routes(self, table):
        output=run("ip","-j","-4","route","show","table",str(table),optional=True)
        return json.loads(output) if output else []

    def policy_owned(self, steam):
        path=self.directory/"policy.json"
        return path.exists() and json.loads(path.read_text()) == [steam["cidr"],steam["table"]]

    def inspect_firewall(self):
        return {table:[line for line in run("iptables-save","-t",table).splitlines()
                       if any(c in line.split() for c in chains.values())]
                for table,chains in CHAINS.items()}

    def clear_policy(self, state):
        steam=state["steam"]
        if self.role!="core" or not steam["enabled"] or not self.policy_owned(steam):
            return
        table=str(steam["table"])
        present=run("ip","-4","rule","show")
        if any(x.startswith("21987:") and f"from {steam['cidr']} lookup {table}" in x for x in present.splitlines()):
            run("ip","rule","del","priority","21987","from",steam["cidr"],"lookup",table)
        if any(str(x.get("protocol"))=="242" and x.get("dev")==state["peer"]["interface"] and x.get("dst")=="default" for x in self.table_routes(table)):
            run("ip","route","del","default","dev",state["peer"]["interface"],"proto","242","table",table)
        (self.directory/"policy.json").unlink(missing_ok=True)

    def firewall(self,state,dry=False):
        specs=specifications(state,self.role)
        for table in ("filter","nat"):
            saved=run("iptables-save","-t",table)
            batch=render_table(table,saved,specs,self.owner)
            if batch:
                run("iptables-restore","--wait","5","--noflush",*(["--test"] if dry else []),stdin=batch)

    def install(self,new,old):
        from shared.common import atomic
        p,previous=new["peer"],old["peer"]
        if old["steam"]!=new["steam"]:
            self.clear_policy(old)
        if p and (p!=previous or new["steam"]!=old["steam"] or new==old):
            wg=p["interface"]
            existing=next((x for x in self.links() if x["ifname"]==wg),None)
            if not existing:
                run("ip","link","add","dev",wg,"type","wireguard")
                run("ip","link","set","dev",wg,"alias",self.owner)
            else:
                require(existing.get("ifalias")==self.owner,"Interface ownership changed",409)
            allowed=self.routes(new)
            if self.role=="core" and new["steam"]["enabled"]:
                allowed=["0.0.0.0/0"]
            args=["wg","set",wg,"private-key",str(self.directory/"private.key"),"listen-port",str(p["listen"])]
            for oldkey in run("wg","show",wg,"peers").split():
                if oldkey!=p["public_key"]:
                    args+=["peer",oldkey,"remove"]
            args+=["peer",p["public_key"],"allowed-ips",",".join(allowed)]
            if p["endpoint"]:
                args+=["endpoint",p["endpoint"],"persistent-keepalive","25"]
            run(*args)
            run("ip","addr","replace",p["local"]+"/32","dev",wg)
            run("ip","link","set",wg,"up")
            for route in set(self.routes(old))-set(self.routes(new)):
                run("ip","route","del",route,"dev",wg,"proto","242",optional=True)
            for route in self.routes(new):
                run("ip","route","replace",route,"dev",wg,"proto","242")
            if self.role=="core" and new["steam"]["enabled"]:
                s=new["steam"]
                atomic(self.directory/"policy.json",json.dumps([s["cidr"],s["table"]]))
                run("ip","route","replace","default","dev",wg,"proto","242","table",str(s["table"]))
                if not any(x.startswith("21987:") for x in run("ip","rule","show").splitlines()):
                    run("ip","rule","add","priority","21987","from",s["cidr"],"lookup",str(s["table"]))
        elif not p and previous:
            owned=any(x["ifname"]==previous["interface"] and x.get("ifalias")==self.owner for x in self.links())
            if owned:
                run("ip","link","del",previous["interface"])
        self.firewall(new)

    def inspect(self,state):
        p=state["peer"]
        result=dict(handshake=0,rx=0,tx=0,public_ip="",route="",endpoint="",live=False)
        if not p:
            return result
        dev=p["interface"]
        for field, command in (("handshake","latest-handshakes"),("rx","transfer"),("endpoint","endpoints")):
            out=run("wg","show",dev,command,optional=True)
            for line in (out or "").splitlines():
                words=line.split()
                if words[0]==p["public_key"]:
                    result[field]=words[1] if field=="endpoint" else int(words[1])
                    if field=="rx":
                        result["tx"]=int(words[2])
                    result["live"]=True
        result["route"]=run("ip","-4","route","get",p["remote"],"from",p["local"],optional=True) or ""
        if self.role=="agent":
            ips=json.loads(run("ip","-j","-4","addr","show","dev",p["wan"]))
            result["public_ip"]=p.get("public_ip") or next((a["local"] for i in ips for a in i["addr_info"] if ipaddress.ip_address(a["local"]).is_global),"")
        return result

    def inspect_existing(self, device):
        device=iface(device)
        peers=run("wg","show",device,"peers").split()
        require(len(peers)==1,"Select a single-peer WireGuard interface for inspection")
        return {"interface":device,"own_public_key":run("wg","show",device,"public-key"),
                "peer_public_key":peers[0],"addresses":json.loads(run("ip","-j","-4","addr","show","dev",device)),
                "allowed_ips":run("wg","show",device,"allowed-ips"),"endpoints":run("wg","show",device,"endpoints")}
