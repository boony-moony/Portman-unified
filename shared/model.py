import ipaddress
import re
import uuid

from shared.common import Problem, domain, flag, iface, integer, ipv4, key, name, port, require, subnet


def fresh():
    return {"revision": 0, "peer": None, "rules": [], "firewall": [], "steam": {"enabled": False, "cidr": "", "table": 51888}}


def identifier():
    return uuid.uuid4().hex


def peer(data, role):
    own, remote = ipv4(data["local"]), ipv4(data["remote"])
    require(own != remote, "Tunnel addresses must be different")
    nets = [subnet(x.strip()) for x in str(data.get("networks", "")).split(",") if x.strip()]
    require(len(nets) <= 16, "Too many destination networks")
    out = dict(local=own, remote=remote, interface=iface(data["interface"]), public_key=key(data["public_key"]),
               listen=port(data["listen"]), networks=", ".join(nets), endpoint="", wan="")
    if role == "core":
        host, sep, number = data["endpoint"].rpartition(":")
        require(sep, "Enter the VPS hostname or IPv4 address followed by its UDP port")
        try:
            host = ipv4(host)
        except Problem:
            require(not re.fullmatch(r"[0-9.]+", host), "Invalid endpoint address")
            host = domain(host)
        out["endpoint"] = f"{host}:{port(number)}"
    else:
        out["wan"] = iface(data["wan"])
        if data.get("public_ip"):
            out["public_ip"]=ipv4(data["public_ip"])
            require(ipaddress.IPv4Address(out["public_ip"]).is_global,"The VPS public address must be globally routable")
        require(out["wan"] != out["interface"], "WAN and tunnel interfaces must differ")
    return out


def protocol(value):
    require(value in ("tcp", "udp", "both"), "Select TCP, UDP or both")
    return value


def protocols(value):
    return ("tcp", "udp") if value == "both" else (value,)


def rule(data):
    return dict(label=name(data["label"], "rule label"), public=port(data["public"]),
                destination=ipv4(data["destination"]), target=port(data["target"]),
                protocol=protocol(data["protocol"]), domain=domain(data["domain"]) if data.get("domain") else "",
                steam=flag(data.get("steam", False)), enabled=flag(data.get("enabled", True)))


def firewall(data):
    action = data["action"]
    require(action in ("allow", "drop"), "Invalid firewall action")
    try:
        source = str(ipaddress.IPv4Network(data["source"], strict=True))
    except ValueError:
        raise Problem("Enter a source IPv4 CIDR")
    return dict(label=name(data["label"]), public=port(data["public"]), protocol=protocol(data["protocol"]),
                source=source, action=action)


def update(state, action, data, role):
    require(state["revision"] == data.get("revision"), "Configuration changed. Refresh and try again.", 409)
    if action == "peer":
        value = peer(data, role)
        if state["peer"]:
            for k in ("interface", "local"):
                require(state["peer"][k] == value[k], "Changing an active interface name or local address requires offline migration")
        state["peer"] = value
    elif action == "steam":
        value = dict(enabled=flag(data["enabled"]), cidr=subnet(data["cidr"]) if data.get("cidr") else "",
                     table=integer(data["table"], 256, 2**31-1, "routing table"))
        require(not value["enabled"] or value["cidr"], "Specify a dedicated game subnet")
        state["steam"] = value
    else:
        require(role == "agent" and action in ("rule.save", "rule.claim", "rule.delete", "firewall.save", "firewall.delete"), "Unsupported networking action")
        items = state["rules" if action.startswith("rule") else "firewall"]
        item_id = data.get("id")
        index = next((i for i, x in enumerate(items) if x["id"] == item_id), None)
        if action=="rule.claim":
            require(isinstance(item_id,str) and re.fullmatch(r"[0-9a-f]{32}",item_id) and index is None,"Resource ID already in use",409)
        elif item_id:
            require(index is not None, "Entry no longer exists", 404)
        if action.endswith(".delete"):
            require(index is not None, "Choose an existing entry")
            items.pop(index)
        else:
            value = (rule if action.startswith("rule") else firewall)(data)
            value["id"] = item_id or identifier()
            if index is None:
                require(len(items) < 512, "Entry limit reached")
                items.append(value)
            else:
                items[index] = value
    p = state["peer"]
    require(p, "Configure a WireGuard peer first")
    owned = set()
    destinations = [ipaddress.IPv4Network(p["remote"] + "/32")]
    destinations.extend(ipaddress.IPv4Network(x.strip()) for x in p["networks"].split(",") if x.strip())
    if state["steam"]["enabled"]:
        game = ipaddress.IPv4Network(state["steam"]["cidr"])
        require(all(ipaddress.IPv4Address(p[k]) not in game for k in ("local","remote")), "Game subnet overlaps the tunnel addresses")
        destinations.append(game)
    for r in state["rules"]:
        require(any(ipaddress.IPv4Address(r["destination"]) in n for n in destinations), "Destination is outside the configured peer routes")
        if r["enabled"]:
            for proto in protocols(r["protocol"]):
                claim = (proto, r["public"])
                require(claim not in owned, f"{proto.upper()} port {r['public']} is already forwarded", 409)
                require(claim != ("udp", p["listen"]), "The WireGuard listener uses this port", 409)
                require(claim != ("tcp",49172), "This TCP port is reserved for the Agent API",409)
                owned.add(claim)
    policies=set()
    for f in state["firewall"]:
        for proto in protocols(f["protocol"]):
            claim=(proto,f["public"],f["source"])
            require(claim not in policies,"Another input policy matches this source and port",409)
            policies.add(claim)
            require(not (f["action"]=="drop" and ((proto=="udp" and f["public"]==p["listen"]) or
                    (proto=="tcp" and f["public"] in (22,49172)))), "This policy would block a management port")
    state["revision"] += 1
    return state
