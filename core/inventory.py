import json
import time

from shared.common import name, port, read, require, save
from shared.model import identifier


def default_groups():
    return [{"id":"games","name":"Games","low":4000,"high":5000,"marks":[]},
            {"id":"outside","name":"Services","low":None,"high":None,"marks":[]}]


def has_port(group, n, groups):
    if group["low"] is None:
        return not any(g["low"] is not None and g["low"] <= n <= g["high"] for g in groups)
    return group["low"] <= n <= group["high"]


def occupancy(groups, services, rules):
    for group in groups:
        used = {}
        def add(n, source):
            if n and has_port(group, n, groups):
                used.setdefault(n, set()).add(source)
        for n in group["marks"]:
            add(n,"manual")
        for s in services:
            add(s["port"], "watched" if s["kind"] == "watched" else "discovered")
        for r in rules:
            add(r["public"], "forwarded" if r["enabled"] else "disabled rule")
        group["occupied"] = [{"port":p,"sources":sorted(v)} for p,v in sorted(used.items())]
    return groups


def change(db, action, data):
    if action == "watch":
        p = port(data["port"])
        values = read(db,"filters",{})
        mode = data["mode"]
        require(mode in ("watch","ignore","normal"), "Invalid port preference")
        if mode == "normal":
            values.pop(str(p),None)
        else:
            values[str(p)] = mode
        save(db,"filters",values)
        return
    groups = read(db,"groups",default_groups())
    group = next((g for g in groups if g["id"] == data.get("id")), None)
    if action == "group.save":
        require(not data.get("id") or group, "Group was removed",409)
        value = {"id":group["id"] if group else identifier(), "name":name(data["name"]),"marks":group["marks"] if group else []}
        require(not any(g != group and g["name"].casefold() == value["name"].casefold() for g in groups), "Group name already exists")
        if value["id"] == "outside":
            value.update(low=None,high=None)
        else:
            low,high = port(data["low"]),port(data["high"])
            require(low <= high, "Range ends before it starts")
            require(not any(g != group and g["low"] is not None and low <= g["high"] and high >= g["low"] for g in groups), "Group ranges overlap")
            require(all(low <= n <= high for n in value["marks"]), "Unmark ports outside the new range first")
            fallback = next(g for g in groups if g["id"]=="outside")
            require(not any(low <= n <= high for n in fallback["marks"]), "Unmark overlapping manual ports in Services first")
            value.update(low=low,high=high)
        if group:
            groups[groups.index(group)] = value
        else:
            groups.insert(-1,value)
    elif action == "group.delete":
        require(group and group["id"] not in ("games","outside"), "Select a custom group")
        groups.remove(group)
    else:
        require(action in ("mark","unmark") and group, "Unknown group operation")
        p = port(data["port"])
        require(has_port(group,p,groups), "Port falls outside this group")
        marks = set(group["marks"])
        if action == "mark":
            marks.add(p)
        else:
            marks.discard(p)
        group["marks"] = sorted(marks)
    save(db,"groups",groups)


def normalise(containers):
    found = []
    for c in containers:
        labels = c.get("Labels") or {}
        title = (labels.get("org.opencontainers.image.title") or labels.get("com.docker.compose.service")
                 or (c.get("Names") or [c["Id"][:12]])[0].lstrip("/"))
        base = dict(container=c["Id"][:12],name=title, project=labels.get("com.docker.compose.project",""))
        if c.get("HostConfig",{}).get("NetworkMode") == "host":
            found.append(dict(base,kind="host network",port=None,internal=None,protocol="",bind=""))
        elif not c.get("Ports"):
            found.append(dict(base,kind="no published ports",port=None,internal=None,protocol="",bind=""))
        for mapping in c.get("Ports") or []:
            found.append(dict(base,kind="published" if mapping.get("PublicPort") else "internal",
                              port=mapping.get("PublicPort"),internal=mapping["PrivatePort"],
                              protocol=mapping["Type"],bind=mapping.get("IP","")))
    return found


def filtered(found, filters):
    result = [s for s in found if filters.get(str(s["port"]))!="ignore"]
    for p, mode in filters.items():
        if mode == "watch":
            result.append(dict(container="",name="Watched port",project="",kind="watched",port=int(p),internal=None,protocol="",bind=""))
    return result


def collect(directory):
    from core.docker_gate import read_gate
    from shared.common import atomic
    from pathlib import Path
    path = Path(directory) / "inventory.json"
    path.parent.mkdir(exist_ok=True, parents=True)
    while True:
        try:
            data = {"services":normalise(read_gate("snapshot")),"at":int(time.time()),"error":""}
        except Exception as exc:
            data = {"services":[],"at":int(time.time()),"error":"Docker inventory unavailable: " + type(exc).__name__}
        atomic(path,json.dumps(data),0o644)
        # Reconcile on lifecycle events and at least every 30 seconds to cover missed events.
        if data["error"]:
            time.sleep(10)
            continue
        try:
            read_gate("event")
        except (OSError, ValueError):
            time.sleep(2)
