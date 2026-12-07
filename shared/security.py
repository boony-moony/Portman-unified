import base64
import hashlib
import hmac
import secrets
import struct
import time

from shared.common import digest, password_hash, read, require, save, verify_password


def login(database,password):
    rate(database,"login",15)
    with database.transaction() as db:
        require(verify_password(password, read(db,"password")),"Incorrect administrator password",401)
        token=secrets.token_urlsafe(40)
        csrf=secrets.token_urlsafe(32)
        db.execute("DELETE FROM sessions WHERE expires < ?",(time.time(),))
        db.execute("INSERT INTO sessions(id,expires,csrf) VALUES(?,?,?)",(digest(token),int(time.time())+8*3600,csrf))
        return token,csrf


def rate(database,label,limit):
    # Persist failures across process restarts and bound the number of distinct buckets.
    with database.transaction() as db:
        times=[t for t in read(db,"attempts."+label,[]) if t>time.time()-300]
        require(len(times)<limit,"Too many attempts. Try again in five minutes.",429)
        save(db,"attempts."+label,times+[time.time()])


def set_password(database,password):
    value=password_hash(password)
    with database.transaction() as db:
        save(db,"password",value)
        db.execute("DELETE FROM sessions")


def session(database,token):
    with database.transaction() as db:
        row=db.execute("SELECT * FROM sessions WHERE id=? AND expires>?",(digest(token),time.time())).fetchone()
    require(row,"Sign in to continue",401)
    return dict(row)


def otp(secret,step):
    raw=hmac.new(base64.b32decode(secret),struct.pack(">Q",step),hashlib.sha1).digest()
    i=raw[-1]&15
    return f"{(int.from_bytes(raw[i:i+4],'big')&0x7fffffff)%1000000:06d}"


def cf_begin(database,sid):
    secret=base64.b32encode(secrets.token_bytes(20)).decode()
    with database.transaction() as db:
        require(not read(db,"cf.auth"),"Cloudflare protection is already configured",409)
        save(db,"cf.pending",dict(secret=secret,sid=sid,expires=time.time()+600))
    return {"secret":secret}


def cf_unlock(database,sid,data,setup=False):
    rate(database,"cloudflare",12)
    with database.transaction() as db:
        auth=read(db,"cf.auth")
        if setup:
            pending=read(db,"cf.pending",{})
            require(not auth and pending.get("sid")==sid and pending["expires"]>time.time(),"Start authenticator setup again")
            require(not verify_password(data["password"],read(db,"password")),"Use a separate Cloudflare password")
            auth={"hash":password_hash(data["password"]),"secret":pending["secret"],"last":0}
        else:
            require(auth and verify_password(data["password"],auth["hash"]),"Invalid Cloudflare credentials",403)
        now=int(time.time())//30
        step=next((s for s in (now-1,now,now+1) if s>auth["last"] and hmac.compare_digest(otp(auth["secret"],s),str(data["code"]))),None)
        require(step is not None,"Invalid or already used authenticator code",403)
        auth["last"]=step
        save(db,"cf.auth",auth)
        if setup:
            save(db,"cf.pending",{})
        db.execute("UPDATE sessions SET cf_until=? WHERE id=?",(int(time.time())+3600,sid))
    return {}


def pairing_code(database):
    code=secrets.token_urlsafe(18)
    database.set("pair.code",{"hash":digest(code),"expires":time.time()+300})
    return {"code":code,"expires_in":300}


def redeem(database,code,peer_key):
    rate(database,"pair",20)
    with database.transaction() as db:
        record=read(db,"pair.code",{})
        require(record.get("expires",0)>time.time() and hmac.compare_digest(record["hash"],digest(code)), "Invalid or expired pairing code",403)
        token=secrets.token_urlsafe(48)
        save(db,"pair.code",{})
        save(db,"agent.auth",{"hash":digest(token),"peer":peer_key})
    return {"token":token}
