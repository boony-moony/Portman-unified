import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import tempfile
import time
from contextlib import closing, contextmanager
from pathlib import Path


class Problem(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def require(condition, message, status=400):
    if not condition:
        raise Problem(message, status)


def integer(value, low, high, label):
    require(re.fullmatch(r"[0-9]{1,10}", str(value)), f"Invalid {label}")
    value = int(value)
    require(low <= value <= high, f"{label} must be between {low} and {high}")
    return value


def port(value):
    return integer(value, 1, 65535, "port")


def ipv4(value):
    try:
        ip = ipaddress.IPv4Address(value)
    except (ValueError, TypeError):
        raise Problem("Enter a valid IPv4 address")
    require(not (ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_link_local or int(ip) == 2**32-1), "Enter a routable unicast IPv4 address")
    return str(ip)


def subnet(value):
    try:
        net = ipaddress.IPv4Network(value, strict=True)
    except (ValueError, TypeError):
        raise Problem("Enter an IPv4 network in canonical CIDR notation")
    require(any(net.subnet_of(ipaddress.IPv4Network(parent)) for parent in
                ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")),
            "Choose a dedicated private source or destination network")
    return str(net)


def name(value, label="name"):
    require(isinstance(value, str) and 0 < len(value.strip()) <= 120, f"Enter a {label} (1–120 characters)")
    return value.strip()


def domain(value):
    labels = str(value).lower().rstrip(".").split(".")
    require(len(labels) > 1 and len(".".join(labels)) <= 253 and all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in labels), "Invalid DNS hostname")
    return ".".join(labels)


def flag(value):
    require(type(value) is bool, "Expected a checkbox value")
    return value


def iface(value):
    require(isinstance(value, str) and re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,14}", value), "Invalid interface name")
    return value


def key(value):
    try:
        decoded = base64.b64decode(value, validate=True)
        require(len(decoded) == 32 and any(decoded), "Invalid WireGuard public key")
    except (TypeError, ValueError):
        raise Problem("Enter a 32-byte base64 WireGuard public key")
    return base64.b64encode(decoded).decode()


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def password_hash(password):
    require(isinstance(password, str) and 12 <= len(password) <= 1024, "Use a password of 12–1024 characters")
    salt = secrets.token_bytes(16)
    result = hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=64*1024*1024)
    return salt.hex() + "." + result.hex()


def verify_password(password, encoded):
    if not encoded or not isinstance(password, str) or len(password) > 1024:
        return False
    salt, wanted = encoded.split(".")
    result = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**15, r=8, p=1, maxmem=64*1024*1024)
    return hmac.compare_digest(result.hex(), wanted)


def atomic(path, data, mode=0o600):
    path = Path(path)
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            os.fchmod(file.fileno(), mode)
            file.write(data.encode() if isinstance(data, str) else data)
            file.flush()
            os.fsync(file.fileno())
        os.replace(tmp, path)
        parent = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        Path(tmp).unlink(missing_ok=True)


class Database:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path = self.directory / "portman.sqlite"
        with self.transaction() as db:
            db.execute("CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, at INTEGER, action TEXT, result TEXT)")
            db.execute("CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, expires INTEGER, csrf TEXT, cf_until INTEGER DEFAULT 0)")
        os.chmod(self.path, 0o600)

    @contextmanager
    def transaction(self):
        db = sqlite3.connect(self.path, timeout=20)
        db.row_factory = sqlite3.Row
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def get(self, k, default=None):
        with self.transaction() as db:
            return read(db, k, default)

    def set(self, k, value):
        with self.transaction() as db:
            save(db, k, value)

    def audit(self, action, result):
        with self.transaction() as db:
            db.execute("INSERT INTO audit(at,action,result) VALUES(?,?,?)", (int(time.time()), action[:160], result[:240]))
            db.execute("DELETE FROM audit WHERE id < (SELECT max(id)-10000 FROM audit)")

    def logs(self):
        with self.transaction() as db:
            return [dict(r) for r in db.execute("SELECT at,action,result FROM audit ORDER BY id DESC LIMIT 150")]

    def backup(self):
        dest = self.directory / "backups"
        dest.mkdir(mode=0o700, exist_ok=True)
        path = dest / (time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3) + ".sqlite")
        with closing(sqlite3.connect(self.path)) as source, closing(sqlite3.connect(path)) as target:
            source.backup(target)
        os.chmod(path, 0o600)
        return path.name


def read(db, k, default=None):
    record = db.execute("SELECT v FROM settings WHERE k=?", (k,)).fetchone()
    return json.loads(record[0]) if record else default


def save(db, k, value):
    db.execute("INSERT INTO settings VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, json.dumps(value)))
