"""Recoverable two-host update. A kernel commit on one machine cannot commit the other."""
import threading

from shared.common import Problem, require


class SteamCoordinator:
    def __init__(self,db,local,remote):
        self.db=db
        self.local=local
        self.remote=remote
        self.lock=threading.RLock()

    def recover(self):
        with self.lock:
            op=self.db.get("steam.pending")
            if not op:
                return
            home=self.local("status")
            vps=self.remote("status")
            same_target=home["steam"]==op["wanted"]==vps["steam"]
            same_original=home["steam"]==op["home"]["steam"] and vps["steam"]==op["vps"]["steam"]
            if not (same_target or same_original):
                safe=(home["revision"]==op["home"]["revision"] and home["steam"]==op["home"]["steam"] and
                      vps["revision"]==op["vps"]["revision"]+1 and vps["steam"]==op["wanted"])
                require(safe,"Steam recovery found newer settings. Inspect both hosts and acknowledge their current state.",409)
                self.remote("steam",dict(op["vps"]["steam"],revision=vps["revision"]))
            self.db.set("steam.pending",None)
            self.db.audit("Steam recovery","Both hosts reconciled")

    def apply(self,data):
        with self.lock:
            self.recover()
            home=self.local("status")
            vps=self.remote("status")
            require(home["revision"]==data.get("local_revision") and vps["revision"]==data.get("revision"),"Network configuration changed",409)
            require(home["peer"] and home["peer"]["interface"]==data.get("interface"),"Choose the configured NAS WireGuard interface")
            from shared.model import update
            from copy import deepcopy
            proposal=update(deepcopy(home),"steam",dict(data,revision=home["revision"]),"core")
            update(deepcopy(vps),"steam",data,"agent")
            self.db.set("steam.pending",{"home":{k:home[k] for k in ("steam","revision")},
                       "vps":{k:vps[k] for k in ("steam","revision")},"wanted":proposal["steam"]})
            try:
                self.remote("steam",data)
                self.local("steam",dict(data,revision=home["revision"]))
            except Problem as exc:
                try:
                    self.recover()
                except Problem as uncertain:
                    raise Problem("Steam update interrupted. The recovery journal is retained: "+str(uncertain),503) from exc
                raise
            self.db.set("steam.pending",None)
            return {"message":"Steam settings applied on both hosts"}

    def acknowledge(self):
        with self.lock:
            require(self.db.get("steam.pending"),"No pending Steam update")
            self.local("status")
            self.remote("status")
            self.db.set("steam.pending",None)
            return {"message":"Current state accepted. Apply the intended settings to synchronise both hosts."}
