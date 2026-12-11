#!/usr/bin/env python3
"""MorphyDK Homelab dashboard - server.

Python standard library only. Runs as the 'dashboard' user via systemd.

  Static files ......... /opt/homelab-dashboard
  Data and secrets ..... /var/lib/homelab-dashboard  (services.json, config.json, SSH key)

The Proxmox host is never touched: data is read through the API with a read-only token
(PVEAuditor), and the certificate is pinned to the fingerprint approved during setup.
Updates run directly in the guests you set up, using an SSH key that in each guest
is locked to one small update script.
"""
import argparse
import base64
import hashlib
import hmac
import http.client
import http.cookies
import json
import os
import pwd
import re
import secrets
import shlex
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

APP_DIR = os.path.dirname(os.path.abspath(__file__))
STATE = os.environ.get("HD_STATE", "/var/lib/homelab-dashboard")
CONFIG = os.path.join(STATE, "config.json")
SERVICES = os.path.join(STATE, "services.json")
BACKUPS = os.path.join(STATE, "backups")
KEY = os.path.join(STATE, "id_ed25519")
UPDATE_REQ = os.path.join(STATE, "update-request")
UPDATE_STATUS = os.path.join(STATE, "update-status.json")

TCP_TIMEOUT = 1.5
MAX_BODY = 256 * 1024
COOKIE = "hd_session"
SESSION_DAYS = 30


def version():
    try:
        with open(os.path.join(APP_DIR, "VERSION"), encoding="utf-8") as fh:
            return fh.read().strip() or "0.0.0"
    except OSError:
        return "0.0.0"


def vtuple(v):
    nums = [int(n) for n in re.findall(r"\d+", str(v or ""))[:3]]
    return tuple(nums + [0] * (3 - len(nums)))


# ---------------------------------------------------------------- files

_file_lock = threading.Lock()


def read_json(path, default):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return default


def write_json(path, data, mode=0o600):
    tmp = f"{path}.tmp{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    os.chmod(tmp, mode)
    os.replace(tmp, path)
    if os.geteuid() == 0:  # run as root by the installer: hand the file to the dashboard user
        try:
            pw = pwd.getpwnam("dashboard")
            os.chown(path, pw.pw_uid, pw.pw_gid)
        except KeyError:
            pass


def load_config():
    return read_json(CONFIG, {})


def save_config(cfg):
    with _file_lock:
        write_json(CONFIG, cfg, 0o600)


# ---------------------------------------------------------------- login

def hash_password(pw):
    salt = secrets.token_bytes(16)
    it = 310_000
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, it)
    return f"pbkdf2_sha256${it}${salt.hex()}${dk.hex()}"


def check_password(pw, stored):
    try:
        _alg, it, salt, digest = stored.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), int(it))
        return hmac.compare_digest(dk.hex(), digest)
    except (ValueError, AttributeError):
        return False


def make_session(cfg):
    exp = int(time.time()) + SESSION_DAYS * 86400
    sig = hmac.new(bytes.fromhex(cfg["session_secret"]), str(exp).encode(), "sha256").hexdigest()
    return f"{exp}.{sig}"


def valid_session(cfg, value):
    try:
        exp, sig = value.split(".", 1)
        if int(exp) < time.time():
            return False
        good = hmac.new(bytes.fromhex(cfg["session_secret"]), exp.encode(), "sha256").hexdigest()
        return hmac.compare_digest(good, sig)
    except (ValueError, KeyError, AttributeError):
        return False


_fails = {}  # ip -> [count, locked_until]
_fails_lock = threading.Lock()


def login_blocked(ip):
    with _fails_lock:
        n, until = _fails.get(ip, (0, 0))
        return until > time.time()


def login_failed(ip):
    with _fails_lock:
        n, _ = _fails.get(ip, (0, 0))
        n += 1
        _fails[ip] = (n, time.time() + 60 if n >= 5 else 0)


def login_ok(ip):
    with _fails_lock:
        _fails.pop(ip, None)


# ---------------------------------------------------------------- services

HOST_RE = re.compile(r"^[A-Za-z0-9.\-]{1,253}$")
ICON_RE = re.compile(r"^[a-z0-9][a-z0-9\-]{0,80}$")


def load_services():
    """If the file is ever damaged, the newest valid backup is used automatically."""
    try:
        return read_json(SERVICES, {"title": "Homelab", "groups": []})
    except (json.JSONDecodeError, UnicodeDecodeError):
        try:
            names = sorted((f for f in os.listdir(BACKUPS) if f.startswith("services-")), reverse=True)
        except OSError:
            names = []
        for name in names:
            try:
                data = validate_services(read_json(os.path.join(BACKUPS, name), None))
                data["_recovered"] = name
                return data
            except (ValueError, json.JSONDecodeError, UnicodeDecodeError, AttributeError):
                continue
        return {"title": "Homelab", "groups": [], "_recovered": "tom"}


def _text(value, field, maxlen, required=False):
    s = str(value if value is not None else "").strip()
    if required and not s:
        raise ValueError(f"{field} is required")
    if len(s) > maxlen:
        raise ValueError(f"{field} is too long (max {maxlen} characters)")
    return s


def validate_services(data, old_comm=None):
    """Validates everything before it is saved. Error messages point at the service.
    old_comm: {host:port: community} from the saved file, so an empty community keeps the old one."""
    if not isinstance(data, dict):
        raise ValueError("Invalid data")
    out = {
        "title": _text(data.get("title"), "Title", 60) or "Homelab",
        "subtitle": _text(data.get("subtitle"), "Subtitle", 120),
        "refresh": 15,
        "slowMs": 150,
        "pxPos": 0,
        "width": data.get("width") if data.get("width") in ("normal", "wide", "full") else "wide",
        "bkFresh": data.get("bkFresh") if data.get("bkFresh") in (24, 48, 168, 336) else 24,
        "groups": [],
    }
    try:
        out["refresh"] = min(3600, max(5, int(data.get("refresh", 15))))
        out["slowMs"] = min(5000, max(10, int(data.get("slowMs", 150))))
    except (TypeError, ValueError):
        raise ValueError("The check interval must be a number")
    groups = data.get("groups")
    if not isinstance(groups, list) or len(groups) > 50:
        raise ValueError("Invalid groups")
    for g in groups:
        gname = _text(g.get("name"), "Group name", 60, required=True)
        items = g.get("items") or []
        if not isinstance(items, list) or len(items) > 200:
            raise ValueError(f"The group '{gname}' is invalid")
        clean = []
        for it in items:
            name = _text(it.get("name"), "Name", 60, required=True)
            where = f"'{name}'"
            url = _text(it.get("url"), f"The address of {where}", 300)
            if url and not re.match(r"^https?://[^\s\"'<>]+$", url):
                raise ValueError(f"The address of {where} must start with http:// or https://")
            host = _text(it.get("host"), f"The host of {where}", 253)
            if host and not HOST_RE.match(host):
                raise ValueError(f"The host of {where} must be an IP address or a hostname")
            port = it.get("port") or (161 if it.get("type") == "ups" else 0)
            try:
                port = int(port)
            except (TypeError, ValueError):
                raise ValueError(f"The port of {where} must be a number")
            if host and not 1 <= port <= 65535:
                raise ValueError(f"The port of {where} must be between 1 and 65535")
            icon = _text(it.get("icon"), f"The icon of {where}", 300)
            if icon and not (ICON_RE.match(icon) or re.match(r"^https://[^\s\"'<>]+$", icon)):
                raise ValueError(f"The icon of {where} must be an icon name (e.g. plex) or an https address")
            item = {"name": name, "desc": _text(it.get("desc"), f"The description of {where}", 120),
                    "url": url, "host": host, "port": port if host else (port or 0), "icon": icon}
            if it.get("type") == "ups":
                if not host:
                    raise ValueError(f"{where} needs the IP address of the UPS network card")
                comm = it.get("community")
                if comm in (None, ""):
                    comm = (old_comm or {}).get(f"{host}:{port or 161}", "")
                comm = _text(comm, f"The SNMP community of {where}", 64) or "public"
                if not re.match(r"^[\x21-\x7e]+$", comm):
                    raise ValueError(f"The SNMP community of {where} may not contain spaces or special characters")
                item.update(type="ups", port=port or 161, community=comm,
                            snmpVer="1" if str(it.get("snmpVer")) == "1" else "2c")
            clean.append(item)
        out["groups"].append({"name": gname, "items": clean})
    px = data.get("pxPos")
    n = len(out["groups"])
    out["pxPos"] = n if px == "bottom" else max(0, min(n, px)) if isinstance(px, int) and not isinstance(px, bool) else 0
    return out


def _public_services(data, authed):
    """The SNMP community is only shown to someone who is logged in."""
    if authed:
        return data
    out = json.loads(json.dumps(data))
    for g in out.get("groups", []):
        for it in g.get("items", []):
            if it.get("type") == "ups":
                it["community"] = ""
    return out


def save_services(data):
    with _file_lock:
        os.makedirs(BACKUPS, exist_ok=True)
        if os.path.exists(SERVICES):
            stamp = time.strftime("%Y%m%d-%H%M%S")
            with open(SERVICES, "rb") as src, open(os.path.join(BACKUPS, f"services-{stamp}.json"), "wb") as dst:
                dst.write(src.read())
            olds = sorted(f for f in os.listdir(BACKUPS) if f.startswith("services-"))
            for f in olds[:-20]:
                os.remove(os.path.join(BACKUPS, f))
        write_json(SERVICES, data, 0o644)


# ---------------------------------------------------------------- status checks

_status_cache = {"at": 0.0, "data": None}
_status_lock = threading.Lock()


def tcp_check(target):
    host, port = target
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=TCP_TIMEOUT):
            return f"{host}:{port}", {"up": True, "ms": round((time.perf_counter() - start) * 1000, 1)}
    except OSError as exc:
        return f"{host}:{port}", {"up": False, "ms": None, "error": exc.__class__.__name__}


# ---------------------------------------------------------------- UPS via SNMP (read-only, RFC 1628 UPS-MIB)
# A tiny SNMP v1/v2c GET client in plain Python. It only ever reads; there is no SET in this code.

UPS_EVENTS = os.path.join(STATE, "ups_events.json")
UPS_POLL = 10          # seconds between polls, also when nobody has the page open
_UPS_BASE = "1.3.6.1.2.1.33.1."
UPS_OIDS = {
    "maker": _UPS_BASE + "1.1.0", "model": _UPS_BASE + "1.2.0",
    "batStatus": _UPS_BASE + "2.1.0", "secOnBat": _UPS_BASE + "2.2.0",
    "minutes": _UPS_BASE + "2.3.0", "charge": _UPS_BASE + "2.4.0", "temp": _UPS_BASE + "2.7.0",
    "inVolt": _UPS_BASE + "3.3.1.3.1", "source": _UPS_BASE + "4.1.0",
    "load": _UPS_BASE + "4.4.1.5.1", "alarms": _UPS_BASE + "6.1.0",
}


def _ber_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, body):
    return bytes([tag]) + _ber_len(len(body)) + body


def _ber_int(v):
    return _tlv(0x02, v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True))


def _ber_oid(oid):
    parts = [int(x) for x in oid.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(reversed(chunk))
    return _tlv(0x06, bytes(out))


def _ber_read(buf, i):
    tag = buf[i]
    n = buf[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(buf[i:i + k], "big")
        i += k
    return tag, buf[i:i + n], i + n


def _oid_str(b):
    parts = [b[0] // 40, b[0] % 40]
    v = 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))


def snmp_get(host, port, community, version, oids, timeout=2.0, retries=1):
    """Returns {oid: value}. Values: int, str, or None (missing). Raises OSError on no answer."""
    ver = 0 if version == "1" else 1
    reqid = int.from_bytes(os.urandom(3), "big")
    binds = b"".join(_tlv(0x30, _ber_oid(o) + b"\x05\x00") for o in oids)
    pdu = _tlv(0xA0, _ber_int(reqid) + _ber_int(0) + _ber_int(0) + _tlv(0x30, binds))
    msg = _tlv(0x30, _ber_int(ver) + _tlv(0x04, community.encode()) + pdu)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.connect((host, port))
        for _ in range(retries + 1):
            sock.send(msg)
            try:
                while True:
                    data = sock.recv(65535)
                    _, body, _ = _ber_read(data, 0)
                    _, _, i = _ber_read(body, 0)           # version
                    _, _, i = _ber_read(body, i)           # community
                    tag, pdu_b, _ = _ber_read(body, i)
                    _, rid, j = _ber_read(pdu_b, 0)
                    if int.from_bytes(rid, "big", signed=True) != reqid:
                        continue                           # an old answer: wait for ours
                    _, est, j = _ber_read(pdu_b, j)
                    _, _, j = _ber_read(pdu_b, j)          # error index
                    err = int.from_bytes(est, "big")
                    if err:
                        raise LookupError(err)
                    _, vbl, _ = _ber_read(pdu_b, j)
                    out, k = {}, 0
                    while k < len(vbl):
                        _, vb, k = _ber_read(vbl, k)
                        _, ob, m = _ber_read(vb, 0)
                        vt, vv, _ = _ber_read(vb, m)
                        if vt == 0x02:
                            val = int.from_bytes(vv, "big", signed=True) if vv else 0
                        elif vt in (0x41, 0x42, 0x43, 0x46):
                            val = int.from_bytes(vv, "big") if vv else 0
                        elif vt == 0x04:
                            val = vv.decode("utf-8", "replace").strip("\x00 ").strip()
                        else:
                            val = None                     # NULL / noSuchObject / noSuchInstance
                        out[_oid_str(ob)] = val
                    return out
            except socket.timeout:
                continue
    raise OSError("no answer (check IP, community and that SNMP is on)")


def ups_read(host, port, community, version):
    oids = list(UPS_OIDS.values())
    try:
        raw = snmp_get(host, port, community, version, oids)
    except LookupError:
        raw = {}                                           # SNMP v1: one missing OID fails all; ask one by one
        for o in oids:
            try:
                raw.update(snmp_get(host, port, community, version, [o], retries=0))
            except (LookupError, OSError):
                raw[o] = None
    v = {k: raw.get(o) for k, o in UPS_OIDS.items()}
    src = v["source"]
    on_bat = src == 5 or bool(v["secOnBat"])
    return {
        "ok": True, "maker": v["maker"] or "", "model": v["model"] or "",
        "charge": v["charge"], "minutes": v["minutes"], "load": v["load"],
        "inVolt": v["inVolt"], "temp": v["temp"], "alarms": v["alarms"] or 0,
        "battery": {1: "unknown", 2: "normal", 3: "low", 4: "depleted"}.get(v["batStatus"], "unknown"),
        "source": {3: "mains", 4: "bypass", 5: "battery", 6: "boost", 7: "buck"}.get(src, "mains" if not on_bat else "battery"),
        "onBattery": on_bat, "secOnBattery": v["secOnBat"] or 0,
    }


_ups = {"data": {}, "track": {}}
_ups_lock = threading.Lock()


def _ups_targets():
    seen = {}
    for g in load_services().get("groups", []):
        for it in g.get("items", []):
            if it.get("type") == "ups" and it.get("host"):
                seen[f'{it["host"]}:{it.get("port") or 161}'] = it
    return seen


def _ups_events():
    ev = read_json(UPS_EVENTS, {})
    return ev if isinstance(ev, dict) else {}


def _ups_note(key, r, now):
    """Remembers power cuts: start, end, lowest charge. Kept in ups_events.json (last 20 per UPS)."""
    tr = _ups["track"].setdefault(key, {})
    if r.get("ok") and r["onBattery"]:
        if not tr.get("start"):
            tr.update(start=now - int(r.get("secOnBattery") or 0), low=r.get("charge"))
        elif r.get("charge") is not None:
            tr["low"] = min(x for x in (tr.get("low"), r["charge"]) if x is not None)
        r["since"] = tr["start"]
    elif r.get("ok") and tr.get("start"):
        ev = _ups_events()
        lst = ev.setdefault(key, [])
        lst.append({"start": tr["start"], "end": now, "low": tr.get("low")})
        ev[key] = lst[-20:]
        write_json(UPS_EVENTS, ev, 0o644)
        tr.clear()
    last = (_ups_events().get(key) or [None])[-1]
    if last:
        r["last"] = last


def ups_poll_once():
    targets = _ups_targets()
    def one(item):
        key, it = item
        host, port = key.rsplit(":", 1)
        try:
            return key, ups_read(host, int(port), it.get("community") or "public", it.get("snmpVer") or "2c")
        except (OSError, ValueError, IndexError) as exc:
            return key, {"ok": False, "error": str(exc) or exc.__class__.__name__}
    results = {}
    if targets:
        with ThreadPoolExecutor(max_workers=min(4, len(targets))) as pool:
            results = dict(pool.map(one, targets.items()))
    now = int(time.time())
    with _ups_lock:
        for key, r in results.items():
            r["at"] = now
            _ups_note(key, r, now)
        _ups["data"] = results


def _ups_loop():
    while True:
        try:
            ups_poll_once()
        except Exception as exc:                            # never let the poller die
            print(f"UPS poll failed: {exc}", file=sys.stderr, flush=True)
        time.sleep(UPS_POLL)


def status():
    with _status_lock:
        if _status_cache["data"] and time.time() - _status_cache["at"] < 5:
            return _status_cache["data"]
        targets = sorted({(it["host"], int(it["port"]))
                          for g in load_services().get("groups", []) for it in g.get("items", [])
                          if it.get("host") and it.get("port") and it.get("type") != "ups"})
        results = {}
        if targets:
            with ThreadPoolExecutor(max_workers=min(32, len(targets))) as pool:
                results = dict(pool.map(tcp_check, targets))
        with _ups_lock:
            ups = dict(_ups["data"])
        data = {"checkedAt": int(time.time() * 1000), "results": results, "ups": ups}
        _status_cache.update(at=time.time(), data=data)
        return data


# ---------------------------------------------------------------- Proxmox API (read-only)

class PveError(Exception):
    pass


def pve_ready(cfg):
    return all(cfg.get(k) for k in ("pve_url", "pve_token_id", "pve_token_secret", "pve_fingerprint"))


def fetch_fingerprint(url, timeout=6):
    u = urllib.parse.urlsplit(url)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((u.hostname, u.port or 8006), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=u.hostname) as s:
            der = s.getpeercert(binary_form=True)
    return ":".join(f"{b:02X}" for b in hashlib.sha256(der).digest())


def pve_get(cfg, path, timeout=8):
    """GET against the Proxmox API. The certificate must match the stored fingerprint, otherwise the token is never sent."""
    u = urllib.parse.urlsplit(cfg["pve_url"])
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    conn = http.client.HTTPSConnection(u.hostname, u.port or 8006, context=ctx, timeout=timeout)
    try:
        conn.connect()
        der = conn.sock.getpeercert(binary_form=True)
        fp = ":".join(f"{b:02X}" for b in hashlib.sha256(der).digest())
        if fp != cfg.get("pve_fingerprint"):
            raise PveError("The Proxmox certificate has changed. If you replaced it yourself, run setup.sh → 2 in the dashboard container again.")
        conn.request("GET", "/api2/json" + path,
                     headers={"Authorization": f"PVEAPIToken={cfg['pve_token_id']}={cfg['pve_token_secret']}"})
        r = conn.getresponse()
        body = r.read()
        if r.status == 401:
            raise PveError("Proxmox rejected the API token (wrong ID or secret)")
        if r.status == 403:
            raise PveError("The API token lacks permissions. Give it the PVEAuditor role on path /")
        if r.status >= 400:
            raise PveError(f"Proxmox answered with error {r.status}")
        return json.loads(body)["data"]
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        raise PveError(f"Cannot reach Proxmox: {exc}") from None
    finally:
        conn.close()


_conf_cache = {}  # (kind, id) -> (tid, conf)


def guest_conf(cfg, node, kind, vmid):
    hit = _conf_cache.get((kind, vmid))
    if hit and time.time() - hit[0] < 300:
        return hit[1]
    try:
        conf = pve_get(cfg, f"/nodes/{node}/{kind}/{vmid}/config")
    except PveError:
        conf = hit[1] if hit else {}
    _conf_cache[(kind, vmid)] = (time.time(), conf)
    return conf


def agent_on(conf):
    a = str(conf.get("agent", ""))
    return a.startswith("1") or "enabled=1" in a


def pve_collect(cfg):
    nodes = pve_get(cfg, "/nodes")
    node = cfg.get("pve_node") or (nodes[0]["node"] if nodes else "pve")
    ns = pve_get(cfg, f"/nodes/{node}/status")
    res = [r for r in pve_get(cfg, "/cluster/resources?type=vm") if r.get("node") == node and not r.get("template")]
    with ThreadPoolExecutor(max_workers=6) as pool:
        confs = list(pool.map(lambda r: guest_conf(cfg, node, "lxc" if r["type"] == "lxc" else "qemu", r["vmid"]), res))
    enrolled = cfg.get("guests") or {}
    guests = []
    for r, conf in zip(res, confs):
        kind = "lxc" if r["type"] == "lxc" else "qemu"
        g = {"id": r["vmid"], "name": r.get("name") or str(r["vmid"]), "type": kind,
             "status": r.get("status", "unknown"), "cpu": r.get("cpu") or 0, "maxcpu": r.get("maxcpu") or 0,
             "mem": r.get("mem") or 0, "maxmem": r.get("maxmem") or 0, "uptime": r.get("uptime") or 0,
             "ostype": conf.get("ostype", ""), "agent": agent_on(conf) if kind == "qemu" else None,
             "onboot": str(conf.get("onboot", "0")) == "1", "tags": r.get("tags", ""), "lock": r.get("lock")}
        e = enrolled.get(str(r["vmid"]))
        if e:
            g["enrolled"] = e.get("ip")
        guests.append(g)
    mem = ns.get("memory") or {}
    cpuinfo = ns.get("cpuinfo") or {}
    return {"node": {"name": node, "cpu": ns.get("cpu"), "cpus": cpuinfo.get("cpus"), "model": cpuinfo.get("model"),
                     "mem_used": mem.get("used"), "mem_total": mem.get("total"), "uptime": ns.get("uptime"),
                     "loadavg": ns.get("loadavg"), "pveversion": ns.get("pveversion")},
            "guests": sorted(guests, key=lambda g: g["id"])}


IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
SKIP_IFACES = ("lo", "docker", "br-", "veth", "virbr", "tailscale", "wg")


def _guest_ips(cfg, node, g):
    key = str(g["id"])
    if g["status"] != "running":
        return key, []
    try:
        if g["type"] == "lxc":
            ifs = pve_get(cfg, f"/nodes/{node}/lxc/{g['id']}/interfaces", timeout=6)
            ips = [str(i.get("inet", "")).split("/")[0] for i in ifs if not str(i.get("name", "")).startswith(SKIP_IFACES)]
        elif g.get("agent"):
            data = pve_get(cfg, f"/nodes/{node}/qemu/{g['id']}/agent/network-get-interfaces", timeout=6)
            ips = [a.get("ip-address", "") for i in data.get("result", [])
                   if not str(i.get("name", "")).startswith(SKIP_IFACES)
                   for a in i.get("ip-addresses") or [] if a.get("ip-address-type") == "ipv4"]
        else:
            ips = []
    except PveError:
        ips = []
    return key, [ip for ip in ips if IPV4.match(ip) and not ip.startswith("127.")]


_px = {"at": 0.0, "data": None, "error": None, "ips": {}, "ips_at": 0.0, "ips_busy": False}
_px_lock = threading.Lock()


def _refresh_ips(cfg, node, guests):
    try:
        with ThreadPoolExecutor(max_workers=6) as pool:
            ips = dict(pool.map(lambda g: _guest_ips(cfg, node, g), guests))
        with _px_lock:
            _px["ips"], _px["ips_at"] = ips, time.time()
    finally:
        with _px_lock:
            _px["ips_busy"] = False


def proxmox():
    cfg = load_config()
    if not pve_ready(cfg):
        return {"configured": False}
    with _px_lock:
        fresh = time.time() - _px["at"] < 8
    if not fresh:
        try:
            data, err = pve_collect(cfg), None
        except PveError as exc:
            data, err = None, str(exc)
        with _px_lock:
            _px["at"], _px["error"] = time.time(), err
            if data:
                _px["data"] = data
    with _px_lock:
        data, err, ips = _px["data"], _px["error"], _px["ips"]
        if data and time.time() - _bk["at"] > BK_EVERY and not _bk["busy"]:
            _bk["busy"] = True
            threading.Thread(target=_refresh_backups, args=(cfg, data["node"]["name"]), daemon=True).start()
        if data:
            _maybe_refresh_info(cfg, data["node"]["name"])
        if data and time.time() - _px["ips_at"] > 90 and not _px["ips_busy"]:
            _px["ips_busy"] = True
            threading.Thread(target=_refresh_ips, args=(cfg, data["node"]["name"], data["guests"]), daemon=True).start()
    out = {"configured": True, "error": err, "pveWeb": cfg["pve_url"].rstrip("/"), "guestScriptV": GUEST_SCRIPT_V,
           "repo": cfg.get("github_repo") or "", "checking": _checking["busy"], "checkedAt": int(_checking["at"] * 1000)}
    if data and not err:
        _cleanup_missing(cfg, {str(g["id"]) for g in data["guests"]})
        cfg = load_config()
    pend = read_json(PENDING, {})
    with _info_lock:
        for kind in ("storage", "disks", "apt"):
            if _info[kind] is not None:
                out[kind] = clone_json(_info[kind])
    with _bk_lock:
        bk = _bk["data"]
        if bk and bk["runs"]:
            out["backups"] = {"at": bk["at"], "runs": bk["runs"], "since": bk["since"], "error": _bk.get("err")}
    if data:
        out.update(clone_json(data))
        enrolled = cfg.get("guests") or {}
        for g in out["guests"]:
            g["ips"] = ips.get(str(g["id"]), [])
            e = enrolled.get(str(g["id"]))
            g["enrolled"] = e.get("ip") if e else None
            g["scriptV"] = int(e.get("v", 1)) if e else None
            g["unreachable"] = bool((e or {}).get("unreachable"))
            g["pending"] = pend.get(str(g["id"])) if e else None
            if "backups" in out:
                g["backup"] = clone_json(bk["guests"].get(str(g["id"]), {}))
            ra = (e or {}).get("reboot_at")
            # the guest has rebooted when its uptime is shorter than the time since the flag was set
            g["rebootNeeded"] = bool(ra) and not (g["status"] == "running" and 0 < (g.get("uptime") or 0) < time.time() - ra)
            if not g["ips"] and e:
                g["ips"] = [e["ip"]]
    return out


# ---------------------------------------------------------------- backups (read-only, from Proxmox's backup task logs)
# Reads the node's vzdump tasks and their logs (Sys.Audit, part of PVEAuditor). Never starts or changes a backup.

_bk = {"at": 0.0, "busy": False, "data": None, "logs": {}}
_bk_lock = threading.Lock()
BK_EVERY = 300
_RE_START = re.compile(r"Starting Backup of VM (\d+)")
_RE_DONE = re.compile(r"Finished Backup of VM (\d+)")
_RE_FAIL = re.compile(r"ERROR: Backup of VM (\d+) failed - (.*)")
_RE_STORAGE = re.compile(r"--storage\s+(\S+)")


def _task_log(cfg, node, upid):
    hit = _bk["logs"].get(upid)
    if hit is not None:
        return hit
    lines = pve_get(cfg, f"/nodes/{node}/tasks/{urllib.parse.quote(upid, safe='')}/log?limit=5000", timeout=10)
    text = [str(x.get("t", "")) for x in lines or []]
    _bk["logs"][upid] = text            # finished tasks never change, so this is cached for good
    return text


def _collect_backups(cfg, node):
    tasks = pve_get(cfg, f"/nodes/{node}/tasks?typefilter=vzdump&limit=40&source=archive", timeout=10) or []
    tasks = sorted((t for t in tasks if t.get("endtime")), key=lambda t: t["endtime"])   # oldest first
    guests = {}
    for t in tasks:
        end = int(t["endtime"])
        try:
            log = _task_log(cfg, node, t["upid"])
        except PveError:
            continue
        storage = next((m.group(1) for line in log[:5] for m in [_RE_STORAGE.search(line)] if m), "")
        started = set()
        for line in log:
            m = _RE_START.search(line)
            if m:
                started.add(m.group(1))
            m = _RE_DONE.search(line)
            if m:
                g = guests.setdefault(m.group(1), {})
                g["last"], g["storage"] = end, storage
                g.pop("fail", None)
            m = _RE_FAIL.search(line)
            if m:
                guests.setdefault(m.group(1), {})["fail"] = {"at": end, "msg": m.group(2).strip()[:300]}
        # a single-guest task that ended in error without the usual ERROR line
        if t.get("status") not in ("OK", None) and t.get("id") and t["id"] in started and not any(_RE_DONE.search(l) for l in log):
            guests.setdefault(t["id"], {}).setdefault("fail", {"at": end, "msg": str(t.get("status"))[:300]})
    keep = {t["upid"] for t in tasks}
    for u in list(_bk["logs"]):
        if u not in keep:
            del _bk["logs"][u]
    return {"at": int(time.time()), "runs": len(tasks), "since": int(tasks[0]["endtime"]) if tasks else None,
            "guests": guests}


def _refresh_backups(cfg, node):
    try:
        data = _collect_backups(cfg, node)
        with _bk_lock:
            _bk["data"], _bk["err"] = data, None
    except PveError as exc:
        with _bk_lock:
            _bk["err"] = str(exc)
    finally:
        with _bk_lock:
            _bk["busy"], _bk["at"] = False, time.time()


# ---------------------------------------------------------------- storage, disks and host updates (read-only)
# storage: Datastore.Audit · disks + host update list: Sys.Audit (newer Proxmox) - all part of PVEAuditor.
# Anything the token may not read is simply left out.

_info = {"storage": None, "disks": None, "apt": None, "at": {}, "busy": set()}
_info_lock = threading.Lock()
INFO_EVERY = {"storage": 60, "disks": 600, "apt": 1800}


def _collect_info(kind, cfg, node):
    if kind == "storage":
        rows = pve_get(cfg, f"/nodes/{node}/storage", timeout=10) or []
        return [{"name": r.get("storage"), "type": r.get("type"), "content": r.get("content", ""),
                 "shared": bool(r.get("shared")), "used": r.get("used") or 0, "total": r.get("total") or 0}
                for r in rows if r.get("enabled", 1) and r.get("active") and (r.get("total") or 0) > 0]
    if kind == "disks":
        rows = pve_get(cfg, f"/nodes/{node}/disks/list", timeout=20) or []
        return [{"dev": r.get("devpath"), "model": r.get("model") or r.get("vendor") or "", "size": r.get("size") or 0,
                 "type": r.get("type") or "", "health": str(r.get("health") or "UNKNOWN"),
                 "wearout": r.get("wearout") if isinstance(r.get("wearout"), (int, float)) else None,
                 "used": r.get("used") or ""} for r in rows]
    if kind == "apt":
        rows = pve_get(cfg, f"/nodes/{node}/apt/update", timeout=20) or []
        pk = [str(r.get("Package", "")) for r in rows]
        return {"n": len(pk), "pk": pk[:40],
                "kernel": any(re.match(r"(proxmox|pve)-kernel", x) for x in pk),
                "pve": any(x.startswith(("pve-", "proxmox-", "qemu-server", "lxc-pve")) for x in pk)}
    return None


def _refresh_info(kind, cfg, node):
    try:
        val = _collect_info(kind, cfg, node)
    except PveError:
        val = None                       # e.g. the read-only token may not read it: leave it out
    except Exception:                    # noqa: BLE001 - never break the page
        val = None
    with _info_lock:
        _info[kind] = val
        _info["at"][kind] = time.time()
        _info["busy"].discard(kind)


def _maybe_refresh_info(cfg, node):
    now = time.time()
    with _info_lock:
        for kind, every in INFO_EVERY.items():
            if now - _info["at"].get(kind, 0) > every and kind not in _info["busy"]:
                _info["busy"].add(kind)
                threading.Thread(target=_refresh_info, args=(kind, cfg, node), daemon=True).start()


_missing_since = {}


def _cleanup_missing(cfg, present):
    """Forgets set-up guests that have been gone from Proxmox for 15 minutes (deleted machines).
    The delay protects against short API hiccups."""
    if not present:
        return
    now = time.time()
    gone = []
    for gid in list((cfg.get("guests") or {}).keys()):
        if gid in present:
            _missing_since.pop(gid, None)
        elif now - _missing_since.setdefault(gid, now) > 900:
            gone.append(gid)
    for gid in gone:
        remove_guest(gid)
        _missing_since.pop(gid, None)


def clone_json(obj):
    return json.loads(json.dumps(obj))


# ---------------------------------------------------------------- guests (updates over SSH)

KNOWN_DIR = os.path.join(STATE, "known_hosts.d")
GUEST_SCRIPT_V = 5  # newest version of the update script in guest.sh
PENDING = os.path.join(STATE, "pending.json")
CHECK_EVERY = 6 * 3600


def guest_cmd(guest_id, ip, command, first=False):
    override = os.environ.get("HD_GUEST_CMD")  # tests only
    if override:
        return shlex.split(override) + [ip, command]
    os.makedirs(KNOWN_DIR, exist_ok=True)
    return ["ssh", "-F", "/dev/null", "-i", KEY, "-o", "BatchMode=yes",
            "-o", f"StrictHostKeyChecking={'accept-new' if first else 'yes'}",
            "-o", f"UserKnownHostsFile={os.path.join(KNOWN_DIR, str(int(guest_id)))}",
            "-o", "ConnectTimeout=6", "-o", "LogLevel=ERROR", "-o", "ServerAliveInterval=30",
            f"root@{ip}", command]


def enroll_guest(guest_id, ip, name):
    if not IPV4.match(ip or "") and not HOST_RE.match(ip or ""):
        raise ValueError("Invalid IP address")
    kh = os.path.join(KNOWN_DIR, str(int(guest_id)))
    if os.path.exists(kh):
        os.remove(kh)  # new enrolment = new fingerprint
    try:
        p = subprocess.run(guest_cmd(guest_id, ip, "hello", first=True), capture_output=True, text=True, timeout=20)
    except subprocess.TimeoutExpired:
        raise ValueError(f"{ip} does not answer on SSH (port 22)") from None
    if p.returncode != 0 or "homelab-dashboard-update" not in p.stdout:
        msg = (p.stderr or p.stdout).strip().splitlines()
        hint = msg[-1] if msg else ""
        if "Permission denied" in hint:
            hint = "the key was rejected. Did you run the command on the machine?"
        elif "Connection refused" in hint:
            hint = "no SSH server is running. Did you run the command on the machine?"
        raise ValueError(f"Could not connect to {ip}: {hint or 'unknown error'}")
    m = re.search(r"homelab-dashboard-update (\d+)", p.stdout)
    script_v = int(m.group(1)) if m else 1
    with _file_lock:
        cfg = load_config()
        old = (cfg.get("guests") or {}).get(str(int(guest_id))) or {}
        entry = {"ip": ip, "name": name, "at": int(time.time()), "v": script_v}
        if old.get("reboot_at"):
            entry["reboot_at"] = old["reboot_at"]
        cfg.setdefault("guests", {})[str(int(guest_id))] = entry
        write_json(CONFIG, cfg, 0o600)
    with _px_lock:
        _px["at"] = 0
    if script_v >= 4:
        threading.Thread(target=check_pending, kwargs={"only": {str(int(guest_id))}}, daemon=True).start()


def remove_guest(guest_id):
    with _file_lock:
        cfg = load_config()
        (cfg.get("guests") or {}).pop(str(int(guest_id)), None)
        write_json(CONFIG, cfg, 0o600)
    forget_guest_files(guest_id)
    kh = os.path.join(KNOWN_DIR, str(int(guest_id)))
    if os.path.exists(kh):
        os.remove(kh)
    with _px_lock:
        _px["at"] = 0


def reboot_guest(guest_id):
    cfg = load_config()
    e = (cfg.get("guests") or {}).get(str(int(guest_id)))
    if not e:
        raise ValueError("This machine is not set up from the dashboard")
    if int(e.get("v", 1)) < 2:
        raise ValueError("NEEDS_RESETUP")
    try:
        p = subprocess.run(guest_cmd(guest_id, e["ip"], "reboot"), capture_output=True, text=True, timeout=20)
    except subprocess.TimeoutExpired:
        raise ValueError(f"{e['ip']} did not answer") from None
    if "@@REBOOTING" not in p.stdout:
        msg = (p.stderr or p.stdout).strip().splitlines()
        raise ValueError(f"Reboot failed: {msg[-1] if msg else 'unknown error'}")
    with _px_lock:
        _px["at"] = 0


def autoremove_guest(guest_id):
    """Runs 'apt-get autoremove' (no --purge) on one guest. Only when the user presses Remove."""
    gid = str(int(guest_id))
    e = (load_config().get("guests") or {}).get(gid)
    if not e:
        raise ValueError("This machine is not set up from the dashboard")
    if int(e.get("v", 1)) < 5:
        raise ValueError("Update the machine's update script first (↻ Update script)")
    with _job_lock:
        if _job["running"]:
            raise ValueError("An update is running. Try again when it is done.")
    try:
        p = subprocess.run(guest_cmd(gid, e["ip"], "autoremove"), capture_output=True, text=True, timeout=900)
    except subprocess.TimeoutExpired:
        raise ValueError(f"{e['ip']} did not finish in time") from None
    if "@@BUSY" in p.stdout:
        raise ValueError("The machine is busy with apt right now. Try again in a minute.")
    if p.returncode != 0:
        msg = (p.stderr or p.stdout).strip().splitlines()
        raise ValueError(f"apt autoremove failed: {msg[-1] if msg else 'unknown error'}")
    m = re.search(r"(\d+) to remove", p.stdout)
    removed = int(m.group(1)) if m else 0
    with _file_lock:
        pend = read_json(PENDING, {})
        if gid in pend:
            pend[gid]["ar"] = 0
            pend[gid]["arPk"] = []
            write_json(PENDING, pend, 0o644)
    threading.Thread(target=check_pending, kwargs={"only": {gid}}, daemon=True).start()
    with _px_lock:
        _px["at"] = 0
    return removed


def mark_reboot(guest_ids_needing, guest_ids_ok):
    """Remembers which guests need a reboot after an update (cleared automatically once they have rebooted)."""
    with _file_lock:
        cfg = load_config()
        gs = cfg.get("guests") or {}
        now = int(time.time())
        for gid in guest_ids_ok:
            e = gs.get(str(gid))
            if e is None:
                continue
            if gid not in guest_ids_needing:
                e.pop("reboot_at", None)
        for gid in guest_ids_needing:
            e = gs.get(str(gid))
            if e is not None:
                e.setdefault("reboot_at", now)
        write_json(CONFIG, cfg, 0o600)


def guest_script(local_ip):
    with open(os.path.join(APP_DIR, "guest.sh"), encoding="utf-8") as fh:
        script = fh.read()
    with open(KEY + ".pub", encoding="utf-8") as fh:
        pub = fh.read().strip()
    repo = load_config().get("github_repo") or ""
    if not re.fullmatch(r"[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+", repo):
        repo = ""
    return (script.replace("__PUBKEY__", pub).replace("__FROM__", local_ip)
            .replace("__REPO__", repo).replace("__VERSION__", version()))


BOOTSTRAP = """#!/bin/sh
# MorphyDK Homelab Dashboard - setup bootstrap. Works as root and with sudo.
U="http://__HOST__/guest.sh"
S=""
if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1; then S="sudo"; else echo "Please run this as root (e.g. su -)"; exit 1; fi
fi
if command -v curl >/dev/null 2>&1; then curl -fsSL "$U" | $S bash -s -- "$@"
elif command -v wget >/dev/null 2>&1; then wget -qO- "$U" | $S bash -s -- "$@"
else echo "Neither curl nor wget found. Install one: apt install curl"; exit 1; fi
"""


def bootstrap_script(host):
    return BOOTSTRAP.replace("__HOST__", host)


def _hello(gid, e):
    try:
        p = subprocess.run(guest_cmd(gid, e["ip"], "hello"), capture_output=True, text=True, timeout=15)
        m = re.search(r"homelab-dashboard-update (\d+)", p.stdout)
        return gid, int(m.group(1)) if m else None
    except (subprocess.TimeoutExpired, OSError):
        return gid, None


_recheck_lock = threading.Lock()


def recheck_versions(wait=False):
    """Asks every set-up guest which script version it has (read-only 'hello')."""
    if not _recheck_lock.acquire(blocking=wait, timeout=60 if wait else -1):
        return
    try:
        guests = dict(load_config().get("guests") or {})
        if not guests:
            return
        with ThreadPoolExecutor(max_workers=8) as pool:
            found = dict(pool.map(lambda kv: _hello(*kv), guests.items()))
        with _file_lock:
            cfg = load_config()
            for gid, v in found.items():
                e = (cfg.get("guests") or {}).get(gid)
                if e is not None and v:
                    e["v"] = v
                    e.pop("unreachable", None)
                elif e is not None:
                    e["unreachable"] = int(time.time())
            write_json(CONFIG, cfg, 0o600)
        with _px_lock:
            _px["at"] = 0
    finally:
        _recheck_lock.release()


def _recheck_loop():
    time.sleep(20)
    while True:
        try:
            recheck_versions()
        except Exception:  # noqa: BLE001
            pass
        time.sleep(600)


_checking = {"busy": False, "at": 0.0}


def _check_one(item):
    gid, e = item
    try:
        p = subprocess.run(guest_cmd(gid, e["ip"], "check"), capture_output=True, text=True, timeout=180)
    except (subprocess.TimeoutExpired, OSError):
        return gid, None
    m = re.search(r"@@PENDING (\d+) (\d+)", p.stdout)
    if not m:
        return gid, None
    r = {"n": int(m.group(1)), "s": int(m.group(2)), "reboot": "@@REBOOT" in p.stdout, "at": int(time.time())}
    a = re.search(r"@@AUTOREMOVE (\d+)([^\n]*)", p.stdout)
    if a:  # script v5+: packages "apt autoremove" would remove
        r["ar"] = int(a.group(1))
        r["arPk"] = [x for x in a.group(2).split() if re.fullmatch(r"[A-Za-z0-9.+:~_-]{1,100}", x)][:40]
    return gid, r


def check_pending(only=None):
    """Asks guests (script v4+) how many updates are waiting. Read-only on the guests."""
    with _px_lock:
        if _checking["busy"]:
            return
        _checking["busy"] = True
        running = {str(g["id"]) for g in (_px["data"] or {}).get("guests", []) if g["status"] == "running"} if _px["data"] else None
    try:
        guests = {gid: e for gid, e in (load_config().get("guests") or {}).items()
                  if int(e.get("v", 1)) >= 4 and (running is None or gid in running) and (only is None or gid in only)}
        if not guests:
            return
        with ThreadPoolExecutor(max_workers=6) as pool:
            found = dict(pool.map(_check_one, guests.items()))
        with _file_lock:
            pend = read_json(PENDING, {})
            for gid, r in found.items():
                if r:
                    pend[gid] = r
            write_json(PENDING, pend, 0o644)
        needs = [int(g) for g, r in found.items() if r and r["reboot"]]
        if needs:
            mark_reboot(needs, [])
    finally:
        with _px_lock:
            _checking.update(busy=False, at=time.time())
            _px["at"] = 0


def _check_loop():
    time.sleep(120)
    while True:
        try:
            check_pending()
        except Exception:  # noqa: BLE001
            pass
        time.sleep(CHECK_EVERY)


def forget_guest_files(gid):
    kh = os.path.join(KNOWN_DIR, str(int(gid)))
    if os.path.exists(kh):
        os.remove(kh)
    with _file_lock:
        pend = read_json(PENDING, {})
        if pend.pop(str(gid), None) is not None:
            write_json(PENDING, pend, 0o644)


def update_scripts():
    """Asks guests with script v3+ to update themselves from the GitHub release matching this dashboard."""
    tag = "v" + version()
    recheck_versions(wait=True)  # act on fresh versions, never on stale ones
    guests = load_config().get("guests") or {}
    todo = {gid: e for gid, e in guests.items() if int(e.get("v", 1)) < GUEST_SCRIPT_V}

    def one(item):
        gid, e = item
        res = {"id": int(gid), "name": e.get("name", gid)}
        if int(e.get("v", 1)) < 3:
            return {**res, "manual": True}
        try:
            p = subprocess.run(guest_cmd(gid, e["ip"], f"selfupdate {tag}"), capture_output=True, text=True, timeout=90)
        except subprocess.TimeoutExpired:
            return {**res, "error": "timed out"}
        if "@@SCRIPT_UPDATED" in p.stdout:
            return {**res, "ok": True}
        msg = (p.stderr or p.stdout).strip().splitlines()
        return {**res, "error": msg[-1] if msg else f"failed (code {p.returncode})"}

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(one, todo.items()))
    recheck_versions()
    threading.Thread(target=check_pending, daemon=True).start()
    return results


# ---------------------------------------------------------------- update job

_job = {"id": 0, "running": False, "lines": [], "guests": {}, "order": [],
        "started": None, "ended": None, "summary": None, "error": None}
_job_lock = threading.Lock()


def start_update(ids):
    cfg = load_config()
    enrolled = cfg.get("guests") or {}
    if not enrolled:
        return False, "No machines are set up for updates yet"
    names = {}
    running = None
    with _px_lock:
        if _px["data"]:
            running = {str(g["id"]) for g in _px["data"]["guests"] if g["status"] == "running"}
            names = {str(g["id"]): g["name"] for g in _px["data"]["guests"]}
    wanted = [str(i) for i in ids] if ids else sorted(enrolled, key=int)
    plan = []
    for gid in wanted:
        e = enrolled.get(gid)
        name = names.get(gid) or (e or {}).get("name") or gid
        if not e:
            plan.append({"id": int(gid), "name": name, "skip": "not set up for updates"})
        elif running is not None and gid not in running:
            plan.append({"id": int(gid), "name": name, "skip": "is stopped"})
        else:
            plan.append({"id": int(gid), "name": name, "ip": e["ip"]})
    with _job_lock:
        if _job["running"]:
            return False, "An update is already running"
        _job.update(id=_job["id"] + 1, running=True, lines=[], order=[], started=int(time.time() * 1000),
                    ended=None, summary=None, error=None,
                    guests={str(p["id"]): {"id": p["id"], "name": p["name"], "state": "waiting"} for p in plan})
        _job["order"] = [str(p["id"]) for p in plan]
    threading.Thread(target=_run_update, args=(plan,), daemon=True).start()
    return True, None


def _job_line(line):
    with _job_lock:
        _job["lines"].append(line)
        if len(_job["lines"]) > 8000:
            del _job["lines"][:1000]


def _set_guest(gid, **kw):
    with _job_lock:
        _job["guests"][str(gid)].update(kw)


class AptProgress:
    """Turns apt output into phases, percent and current package."""

    def __init__(self):
        self.total = None
        self.got = self.unpacked = self.setup = self.hits = 0
        self.pkgs = []
        self.phase, self.pct, self.pkg = "connecting", 1, ""

    def feed(self, line):
        t = line.split()
        if line.startswith(("Hit:", "Get:", "Ign:")) and self.total is None:
            self.hits += 1
            self.phase, self.pct = "fetching package lists", min(14, 3 + self.hits * 2)
        elif line.startswith("Reading package lists") and self.total is None:
            self.phase, self.pct = "reading package lists", max(self.pct, 15)
        elif line.startswith("Calculating upgrade"):
            self.phase, self.pct = "calculating upgrade", 18
        elif (m := re.match(r"^(\d+) upgraded, (\d+) newly installed", line)):
            self.total = int(m.group(1)) + int(m.group(2))
            if self.total == 0:
                self.phase, self.pct = "already up to date", 99
            else:
                self.phase, self.pct = f"{self.total} packages to update", 20
        elif line.startswith("Get:") and self.total:
            self.got += 1
            self.pkg = t[4] if len(t) > 4 else ""
            self.phase, self.pct = "downloading", 20 + 35 * min(1, self.got / self.total)
        elif line.startswith("Unpacking ") and self.total:
            self.unpacked += 1
            self.pkg = t[1].split(":")[0] if len(t) > 1 else ""
            if self.pkg and self.pkg not in self.pkgs and len(self.pkgs) < 300:
                self.pkgs.append(self.pkg)
            self.phase, self.pct = "unpacking", 55 + 20 * min(1, self.unpacked / self.total)
        elif line.startswith("Setting up ") and self.total:
            self.setup += 1
            self.pkg = t[2].split(":")[0] if len(t) > 2 else ""
            self.phase, self.pct = "installing", min(99, 75 + 24 * min(1, self.setup / self.total))
        elif line.startswith("Processing triggers"):
            self.phase, self.pkg = "finishing", ""
        else:
            return False
        self.pct = round(self.pct, 1)
        return True


def _run_update(plan):
    done = {"ok": 0, "failed": 0, "skipped": 0, "upgraded": 0, "reboot": []}
    try:
        for p in plan:
            if p.get("skip"):
                _set_guest(p["id"], state="skipped", reason=p["skip"], pct=100)
                done["skipped"] += 1
                continue
            started = int(time.time() * 1000)
            prog = AptProgress()
            _set_guest(p["id"], state="running", ip=p["ip"], started=started, phase=prog.phase, pct=prog.pct, pkg="")
            _job_line(f"━━━ {p['name']} ({p['ip']}) ━━━")
            reboot, busy = False, False
            try:
                proc = subprocess.Popen(guest_cmd(p["id"], p["ip"], "run"), stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, text=True, bufsize=1, errors="replace")
                for raw in proc.stdout:
                    line = raw.rstrip("\n")
                    if line.strip() == "@@REBOOT":
                        reboot = True
                        continue
                    if line.strip() == "@@BUSY":
                        busy = True
                        continue
                    if prog.feed(line):
                        _set_guest(p["id"], phase=prog.phase, pct=prog.pct, pkg=prog.pkg, total=prog.total)
                    _job_line(line)
                rc = proc.wait()
                reason = None
                if busy:
                    rc, reason = 1, "the machine is already running an update"
                elif rc == 255:
                    reason = "could not connect (SSH)"
                elif rc != 0:
                    reason = f"apt failed (code {rc}) - see the technical log"
            except OSError as exc:
                rc, reason = 1, str(exc)
            if reason:
                _job_line(f"ERROR: {reason}")
            ok = rc == 0
            upgraded = prog.total or 0
            _set_guest(p["id"], state="ok" if ok else "failed", upgraded=upgraded if ok else 0, reboot=reboot,
                       reason=reason, pct=100, phase="done" if ok else "failed", pkg="",
                       pkgs=prog.pkgs, ended=int(time.time() * 1000))
            done["ok" if ok else "failed"] += 1
            done["upgraded"] += upgraded if ok else 0
            if reboot:
                done["reboot"].append(p["name"])
        with _job_lock:
            _job["summary"] = done
            ok_ids = [g["id"] for g in _job["guests"].values() if g.get("state") == "ok"]
            reboot_ids = [g["id"] for g in _job["guests"].values() if g.get("state") == "ok" and g.get("reboot")]
        mark_reboot(reboot_ids, ok_ids)
        with _file_lock:
            pend = read_json(PENDING, {})
            for gid in ok_ids:
                pend[str(gid)] = {"n": 0, "s": 0, "reboot": gid in reboot_ids, "at": int(time.time())}
            write_json(PENDING, pend, 0o644)
        # a fresh check right after the update finds packages that can now be autoremoved
        threading.Thread(target=check_pending, kwargs={"only": {str(g) for g in ok_ids}}, daemon=True).start()
        threading.Thread(target=recheck_versions, daemon=True).start()
        with _px_lock:
            _px["at"] = 0
    except Exception as exc:  # noqa: BLE001
        with _job_lock:
            _job["error"] = str(exc)
    finally:
        with _job_lock:
            _job["running"] = False
            _job["ended"] = int(time.time() * 1000)


def job_view(since):
    with _job_lock:
        return {"id": _job["id"], "running": _job["running"], "started": _job["started"], "ended": _job["ended"],
                "summary": _job["summary"], "error": _job["error"],
                "guests": [_job["guests"][k] for k in _job["order"]],
                "total": len(_job["lines"]), "lines": _job["lines"][since:] if since >= 0 else []}


# ---------------------------------------------------------------- versions

_gh = {"at": 0.0, "latest": None, "error": None, "busy": False}
_gh_lock = threading.Lock()


def _fetch_latest(repo):
    try:
        req = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases/latest",
                                     headers={"User-Agent": "homelab-dashboard", "Accept": "application/vnd.github+json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            tag = json.load(r).get("tag_name")
        with _gh_lock:
            _gh.update(latest=tag, error=None)
    except Exception as exc:  # noqa: BLE001
        with _gh_lock:
            _gh["error"] = "No releases found on GitHub yet" if "404" in str(exc) else str(exc)
    finally:
        with _gh_lock:
            _gh.update(at=time.time(), busy=False)


def version_info(force=False):
    cfg = load_config()
    repo = cfg.get("github_repo") or ""
    with _gh_lock:
        if repo and not _gh["busy"] and (force or time.time() - _gh["at"] > 3600):
            _gh["busy"] = True
            threading.Thread(target=_fetch_latest, args=(repo,), daemon=True).start()
        latest, err = _gh["latest"], _gh["error"]
    cur = version()
    return {"current": cur, "latest": latest, "newer": bool(latest and vtuple(latest) > vtuple(cur)),
            "repo": repo, "autoUpdate": bool(cfg.get("auto_update", True)), "checkError": err,
            "selfUpdate": read_json(UPDATE_STATUS, None), "requested": os.path.exists(UPDATE_REQ)}


# ---------------------------------------------------------------- HTTP

# ---------------------------------------------------------------- home-screen app (icons and manifest, built in)
# The icons live in this file so no extra files need installing or updating.
ICONS = {
    "/icon-180.png": (
        "iVBORw0KGgoAAAANSUhEUgAAALQAAAC0CAMAAAAKE/YAAAADAFBMVEXq7v/j6f/g5v/d4//a4f/Y4P7W3//U3P7S2//R2v7O2P/N1v7K1f/I0/7Jz/7Rxf/G"
        "z/7E0P/Eyv3Bzf+9yv68x/y8xP+7xP+/wv++w/+9w/+6x/+4xv+6xf+4xf25w/yzxPhxzsc005k00Zgyy5TJvv/Fv//DwP/Dv/7Nuv7Lu/7JvP7Mtf3Bwf+8"
        "wfy4p/qaoe6Ziuxrlsh4hL95dbttY7JBVZ89SpEyTbgxS7QySqsySaAeYFoeU2EwSrEvSakvSKwuR6svR6VcM48+N3ltKa5GKnkxRZYzQH40N3Q4K2ouRqct"
        "RaUsRaUsRKQuRaEtRKEsQ6AtQpYtPoItMmorQp4qQZsqQJkqP5YpPpUpPpQqP44oPZEnPI8oPIwpPIIoOXopMGYmOoslOYclOIUkN4IfO2AkNnkjNXkiNHsi"
        "M3chMnYgMXQjMm8gMHEjMWkbMk0hL2gfL28fLmsfLWYeLmweLWkeLGcdLGgdK2YfLGMcKmMfLFsdKVsbKF4TKzhtJ69qJqtoJqdnJaZmJKRkJqFkJKFhJJxh"
        "I5xfI5ldJJZdIpZZI49aIZFXIY1WIIxUH4lSIYRSH4VQH4JJJXxKIXxKIHpQHoJOHn9KHnhMHXxKHXlIHHZHG3RFHHFEG3BEGm89JGs+H2lBG2w9HGVAGmo9"
        "GmU+GWc8GWQ7GWI0I2AoI1Q1HVwoHU44GV43GVszGVYrGUw4F100F1gyFlUyFVQvFlAvFVAsFkstFEwpFUclFUIoE0UkE0AlEkEkET8aJ1oZJlgaJVQbJEoY"
        "JFQYI1IXIlAWI0kRJDEaIEsWIEsaHkAVIEgUHkUUHT4THEAPHS0gFj0XFzMSGjkRFzIhEjweEjcbETIUEisQFzQNGCcPFS4NFCUOEigOESILEiEfEDYbDzEY"
        "EC0XDisSDyUNDx0MDx8WDCgRDCEODR0OCx0NDRwNCxsNChsMDRoMCxoMChoKDyAKDh4KDh0KDRwKDRsJDRwJDBoLCxkLCxgKCxgKCxcJCxcJCxYICxgJCRak"
        "ZZKzAAApiElEQVR42rXcB3xUVb4H8JFOQpAUukKeioIuIZhkorC7NFeSgHQ0EkoiIAgGDCBIdUUBRSyRoijSWQUUUAEB6RF4SlGpKghSgvQWasDn+7fT7kwC"
        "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"
    ),
    "/icon-192.png": (
        "iVBORw0KGgoAAAANSUhEUgAAAMAAAADACAMAAABlApw1AAADAFBMVEXr7//j6P/f5f/c4//a4f/Y4P7W3v/U3P7S2//R2v7O2P/N1v7K1f/I0//G0f7E0P/K"
        "yP7Bzf+9yv68x/28xP+7xP+/wv++w/+9w/+8w/65x/+6xf+4xf25w/yzxPhwzsY005k00ZgyzpXKvv/Gvv7DwP/Dv/7Lu/7IvP3Nuv7Ptv3Bwf/AwP68wfy0"
        "p/Wep+aekOdyoNJ/kNaSg+Bza7hBU6I6SpMyTbgxS7QySqsySZ8eYFodU10wSrEuSagvSKwuR6svR6RiMpNFMn5vKbJOKYQ3QoI7N3g6L3A5KWsuRqgtRaYu"
        "RaMvRZkuQpEwPnwvOXQvL2YsRKMsQ6ArQp4qQZwrQZkqQJkpP5cqQJYrQJApPpQoPZIpPY4qPYQpOn8qOHEqL2UnO44mOoklOYclOIMkN4IkNoAjNX8iNHwf"
        "PFojNmwjNW8jNHMiM3AhMnYgMXQgMWMgMHEfL24fLm0eLm4hL2geLmsfLWYeLWkdLGgdK2YcK2YeLGMgLVocKmIfKVcbKF4TLDltJ69qJqtoJqdnJaZmJKRk"
        "JqFkJKFhJJxhI5xfI5ldJJZdIpZZI49aIZFXIY1XII1VIIpUIIhSIYRSH4VQH4JJJXxKIXtKIHlQHoJNHn9JHnhMHXxKHXlIHHZHG3VFHHFEG3BEGm88JGo+"
        "HmhBG2w9HGU/Gmk8GmQ+GWc8GWQ7GGI0I18nJFM2HV0pHU44GF42GVsxGVMpGUk4F101F1gyFlUyFVQvFlAtFk0tFE0qFkgpFEgpE0clFUIlE0ElEkAaJ1sZ"
        "JlkZJVcaJVQbJEoYJFQYI1IXIlAWI0oRJDMXIEsaHj8VHkYUHkUUHDwTHUETGz4PHS0fFjwWFzISGjkRFzEhEjwfEjgcETQVEiwQFzQNGCYPFS8NFCYOEigO"
        "ESILEiIfEDYbDzEYEC4XDisUDigQDiARDCEMECENDxsNDBwNCxsMCxoNChsKDyAKDh4KDh0KDR0KDRsJDRwKDBoLCxkLCxgKCxgKCxcJCxcJCxYICxgKCheg"
        "92FGAAAuIklEQVR42rWdB3iUVbe2R+khJCTUIMnxU7EciKP5MlFQUUBDJ1GKFEMCASkCFhDpReGICHYIxShEmihFiSIioiJEQAQsSFFpAkICGHr9/FfZZe13"
        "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"
    ),
    "/icon-512.png": (
        "iVBORw0KGgoAAAANSUhEUgAAAgAAAAIACAMAAADDpiTIAAADAFBMVEXq7v/j6f/g5v/c4//a4f/X3//U3f/S2//Q2v/O2P/N1//K1f/I0//Jzv/Fz//Czv++"
        "y/+8yf+9xf+8xP+7xP+8xfW9w/+8w/+/wv+9wv66x/+4xv+5xf+4xf25w/21xPuXx+M01Zo005o005k005g00pgyzZXKvP7Ivf7Gvv7DwP7Ev/7Fvv7Nuv7L"
        "u/7PuP7Bwf7Awf69wf3BwP6/pvyoovGuifqDm/GHjeBTXZ86Tp40Ta40SZoyTbcxS7QwSrIwSawxR54fYVwbVVIvSa4uSKcuR6ouRqktRqgtRqFjMZZnKaND"
        "Nn5GKns0QoQ3O3k5MXA5KmotRaYtRKMsRKMsQ6IsQ6AvRJctQZIuPn8uOXQuL2UrQ6ArQp4qQZsqQJoqQJcpP5YpPpUpPpAoPZEnPI8pPIYpOXgpMGUmOosl"
        "OYclOIUkN4IjNoAgOWMjNXciNHUiM3ghMnchMXQgMXMiMW0eMVUhL2kfL24eLmwfLWYeLWkdLGgdK2YfLGMcKmMcKWEfK1cbKF8UKzxtJ69qJqtoJadnJKRl"
        "JKNiJJ9hI5xfI5leIpdbIpJaIZFXIY5XII1VIIpUH4hRIoNTH4ZQH4NJJHpKIHtQHoJOHn9LHnxMHXxKHXlJHHdGHHRFHHJEG3BEGm89JGo+IGdBHG08HGZA"
        "Gmo9GmU+GWc8GWQ7GWI1ImA1HVsoJFQoHk44Gl43GF0wGlMnGkc4F100F1gyFlUyFVQvFlAtFU0tFE0qFUkqE0coFEYlFUIlE0EmEkIjET4aJ1oZJlkZJVYY"
        "JFMXIlEXIk8aI0YSIzoYH0kVH0gUHkYZHjwUHUATHEAPHS4eFzwXFisSGjoTFichEjwgEjkdETYXEi8RGTcQFzMNGCcOFSsOEysNEikMEiIfEDccDzMaDzAX"
        "Dy0VDikVDSgRDiUSDCMPDR8PCx4NCxsNChsNCRwMDyELDRwLCxkLCxgMChoLChkLCRkJDx4KDh0KDR0KDRwJDR0JDRsJDBoKCxgKCxcKCxYJCxcJCxYJCBWR"
        "Zc63AAC5VElEQVR42uW9CbzI1br/r1OhOIYGU+Ge3/3f22k8xc/9741TdELjRgpbEootTSRkSDgN55zmdgkpY5ExQ5FIg4hUJENHUUmlovpHGU7n/Ne8nmet"
        "Z63v+m76/e7rdR/2tm27c3+v3/Nen2dYz1qrXNOOHTt2cK25sKbNmzZt7lpj8HULx5o1adGEtBbig/1C1rxF8+bh/33+f5v/n3f/39YRW1P1Z0/SinsWGysR"
        "VlTiWZ8+ffr7NlBYr04DB/fqNcyxEWEbMGI5txUrVoZtDTD0lzWbub334Yfr3luHbL028GWaZf18uY49uF2nrLuwbty6Crvmmmu6GLuaWfOrr27P/mhv7Mp2"
        "UWtivrrC/NG+XXtoVwvrcrX4v9GcfbD/o/L/Ov9/R/du4v9N+v+FPZRdr6zj9b2l3cDtRmk3Aetr7dY+/fqU9GN2G7fbtQ1iNkTY0CFD7xh6xx133ClsOLeB"
        "I7m9puz1119/Q9pyaW+++eYKa6tWrRqxajW3t5W9w+xdZe9b2yztww8/XPOhtC3cPlL2sbCtH29l9i229d/msT3s5/fIr/aoD/bZGPubAsAQcF13DkE3DcE1"
        "ggAFwdVdJADCOndu31kRwOyKK6+grN0Vlze5nH2Gxn72yvbsv72S/Q907ny1tS4KgGuESfcr7wfdbwC44QYAAOX+W4X161civW8AGDTIADB0qHS/BGA4A2Dk"
        "yOG9LACvCwP+fxO6f5Xw/KoRzPfK/cbzjvut9w0A1vfK+QIA6/4fme3hv7hDf9yTw9bT3967l33w344CKAkQ7u/aratwRZdrgABc3bw9UwDmOeV87G9ml8tf"
        "xhgA/Bty7RsIrtT0tO/sEKABuMYoAESA/b+UVoAbegMCbrqRXP/CXABulwBoAiwAQgFGQgV4HRDgA8AJWMUBgMufBOB9H4AP3dXvEsAY2MMh4ADkIUD8PHb7"
        "XuD+PXscBZDel8u/mwgAYv1fY/zfvrlwvwbgCgoAZE3EZ+79y5ESXNmeQyB0xBJwtQCgCwYAhYAergjoEIAkIAWA2zEAg6T/JQEeACNNBIAh4E0nAEgFsAS8"
        "824EgA83IwA+igLwo5CAPWUBwF336G+eAiD/Q/2/WvpfA6CX/5XtrPOZl7mrL6cAEHaFUAKlAzISCA0AKiBzgC4gCBgNwDHAEMAAgEHAVYCbwgrgxQAfgJFI"
        "AV57/XU3B0AErBYKsMoqQJ4QYCTg40AMkH7PGwKgAsh1v9eaDQHY/92J9a89xADQ4n0FCPz+yicAEFKAdEB4n8uAjQMCAEyA1IDrXAKoJNDPAjIBuN2GgCE6"
        "CbjTZoFQAeJJwIrVq5wQ8HYyAB+GcgCrAAyAH/ccUg4g178NAUAB/CKgqwIAr38IgHJ/u5j3L7z8wibsA31P6YDOBQQDIBuUAHRBEiAQcPPAGABkFthXAeAl"
        "AToEOFmgkAANwEg6CVhuAVgFQsDqKACIAFMFfLQlrgDc7T86MT01BECnQ+MAdLiuByoATPzX/kfr/+r2LXD2J4J70CgAhA5cYSLBlU4UaH51F6gBHEVcCTgS"
        "0JF99HZjQCQNBADgNFBngUgCGADD6RhAZoEqBNgY8M677wQlIJAEBiXgx7IA4FYBGAEXABsAusoEQDcBtHc6cwA688pPZ/Q87rsEXMh8Lq3V5a2asA+fgXaX"
        "GwKcPAABcA2sBK4jCQAAAARuCsaAkltv6xcFgFaA18gsEOUAq1YIBeA5AMgCDwWAj90coKwA7A0YCYBuAhH+v5o5qoWo/E3sd9I+6fpWF2oALmQAyL9e7lAg"
        "owf/aK/iAC8vZZ9BAtDFqwWpUpADgKNAvA4oubUfXQeINhAiYDhQgJFkFvim1wlwFCA5BNgs8GNSAb4Vgb+sfYDUEGD83430v0jXWoDaD8d+7fJW4kNYywtb"
        "Nmkp/yb+FWqA7QuoKHB1Z9VpNBrQ5RrdD8TNgAAAWVlAX60AXi9oEKwDcBaoARhJZYF+Hag6gQQBmTlAdifIq+tjJlK+vQyAvUEBcABAFUBXyv/MS+1atJNt"
        "v3ZC/R33c/9fyJ2tPlq2YgCor5UsQAS0BlzR3mhAewyATAOCQUADcH1EAW4KK4BfB/gEIAV4LbMX6LSC383sBFkFiIaAbwEAPx7mEIAFoLtOAHAD0PT/GQDt"
        "dPBH/ter3q5/rQAtxTfVL8DAFbZLrAhor1rNXYhakMgDr+9hALg+3ArAMUAA0I+qA6D/TTM4DwBcAnAIgDlgIAkAewExBRDd/B/TcwC57NMUAGYAsAPQBTQA"
        "hfu5BDAFsNEfrn7odwuAUICWrXQQ0DoAMwEJgSSgvWg0uQR06xoioAeVA0QkoC8H4Fa9G2QkIFYI+jlAOAuMhoC4Any0JVYD/GohYA8FgNoDdAOAKP8FAKL0"
        "bwfd30rKvHQ6Ng4AM0mBIqDVhaAeVEAJvFQIQATQeaDRAAgA2hKkAegrALgtoABOK2j4nW4O8FosC7RlYF4AMhrB3P0//7znZ2ahzR2n17/HrPBkBQABoGtX"
        "twPYWXiHN38EALDzo1f/hZT3BQDWjA4AETDJoCoHm7cHBHi7Qv6uYEe1J+ACEOoF8RBAEzDEiwF33kkmga9HygAHgHfeTQoBHwGji8Aff9z7Iwdg7/q97NPe"
        "nyOrPiEEGFQMAN0zKgDZ/mPpH9vfR+H/QhjxKYMAWB1AYUCXAwIBBAAKAnQW0NHzv9cJuAkrQD8vBIAkYIjyvyDAU4DXogBABVgdVYD33T5AyP+gDfTzz0oB"
        "flYmd/O8LV5nhaeGACMARAXQ+Wq59y+S/yaw9Wdjf8uWlP+btWzWpJn7Ta8o1ARcCQG42m8JE7uCDgDZdUBfmAPgKoAoA4YPvxMDQGWBRBKYsR8INgP1ZlBW"
        "DODr3gGA/+1nf/1nh4A9e8361wrAm8BUCwglAFdqAAj/t/JdbwFo5hHg1AO6GGgvGk1XEwT4WwIOANd7cyFkHSAAuLXfbeRUiB4KsUNBEICRSTMhCSEA7QVZ"
        "BdiStRv8ow8AjwnSo8FGT6ICwAxAZoBgC6CzDQAcgHZW/VXXB6/+Zi2Ny5s1u6DJBR4ALVvqOKCag7YpJABAGhDPA60CxAaDPABoBRhENIMdBYBZoJ8D8A1B"
        "XwGckbDNm8ndwC1qN4hsBEoA9ggA9v7smVz5VK9f9gGcuG9/BuYAsgdECkBn5X+xhcMnfGTT93Ih5Y70s/XOfze7oNkFwpo1YV+15L8RB04m0M5qQAszJKgl"
        "QLSDeHLSXW4M43Zgxx5+FhirA0r6xmLA0CEagDtoABwJcJLAFasSQgClAMb/dBtAAcCbwa4C6GAghX1vTgXgAHR3MgBvD1BN//H+nwBAm8j9vdivHG+sicCA"
        "UwAZsNkgaAvyfYF2LcCYmPU/nA3BeaABwCOAigFaARwCBsEk4A4agHAZEMkB3iY2gzYHBkK2RHrBloD14jNy/j7x+2e9xEkA1Np3wgT7m8oB0BQAbAF0Fi1g"
        "tf/HPKQHPC68XPf8oPJf4FsT8xWjAKqAygUvR3kAKzNFQ4DIAnQQuK57DIAbMgEQCnAb2QoissAUAN4Mh4C3QQgg/Q/3AmKtQEXAjwoAxcA+5f59P/NfAgE8"
        "8gMUgGoI6xDgZgCoAmgvIoAa/mhnAJD9fbT+Kf8DAC4QwcCvBmw/gP8faCEGRAgJCPQCnBCQEQNuzQgBMgcIA/BaqgL4mwGuAGz+0G0Fb1EQOFmAYOBHbbAR"
        "ZBVAfdqzZw8iQAPgxn5gIgToJoDuAdkA0FlnADIBEGPeYr9fZX/G9zbqRwBwVQAS0E4OibRrIWoBFwAjAd2CAFwfGw20ABT3vRVIwO3xRkC2AizPCAHv5AJA"
        "xoGPCQIsACof3CP9LVy/T2iAEgEnyQMhgKoCBAAyAMQygCtUAiBn/MTAh9zrs/p/QcCauN/ABFyIMkEOQLvOYFbcBAEiC3AV4PrInrBNAjUAt0UAyKkAIAtc"
        "vcJVgAgB6GDIh2H/f/utBwDPBxQDNhOQuQAkQAFAlohAAeAciB0DRhmA3LgVAFxo4r9d/i3l6vbsvAvOa3KeC8AFUQ1o0U5NB9AAdHezAFcB4lmgUgDbCXAP"
        "B9gyIBuAN/ztQA8Awv9YA1wF4OXAli0+AhYAvh38888/8i4QZ0CSIJy/z8aBtCrAAOD3AK7u4vYAtQJcqOI/iP3NLgiaDwBnoBkuBuC2AAegMy4F3R2B6xQB"
        "GoAeSAJ6UzHAUwDm/37UYKhVAC8EpHSCDABvh3MAGgBAAPC/jgGMAV8BfhT+twigOKDn/nMD0EVmgVAArpTj/7IFKADA6z/sf6kA5/kAmDjgJIIcAHFyjOWB"
        "nb1K0BJAAZCUBFgA+gXGwobARoCnAK85g8FOFbDKUYDoRBAHYLMBgEZgqzWgAPKUEGcAIqDKAdEVSOwD/MQBcCaBu4AMoP3VtgMgI8CFTeR+no3/pPvPM8YB"
        "8Am4AGkATAOasImjWBBwu4EBBQiOhmYC4MyERBSAyAKtAqyOnQyxzSAAwBbXAgCIctAmAhqBPftsHNiXOA+gFQDvA7s9QCkAagLgwiYtYPXfTPi/GVr0wPvM"
        "/ij/8GSgWTOcCVoAxLZgZ1QKellARAFSAAAzIW4rcOjQkAIkhADbCVwdHQcAieCazUACKBFwCFi/1bQERDZgEVCZoCoKMieCftr7009AAXQN0MUjoLNa/6oD"
        "3ERN+tDh/zzsfQuAgMCpBpAG6HYQA4CQAFMJdndjQACA4BExDcBtgaEgdyps4J0jQ5sBVCPAhIDVmdvBBACuAvwda8BWkANIBiACujGwTyUC2SHAAAC2gWEN"
        "ILpA6gxAOwsAb/+0ovX/PM/OBQCc52cCIA9wAOjstQPBgDBoBXAAQklAMAcQjYB+9FjgkBAAKQdEHQBwCHA2hH0AMAHc+x4BW9fbilAhoCvCn3UquE8iILd7"
        "CQD42hfGv+QAuJNAOALoI2CqASyHPMn17/r+3PPYrz+ee14IAUIC5LyBOjTYGTSDuqC5EFAHdES3BYSnQkIKEN8PRACMTOgErQiGAEcD3qcAQAj8nXn/73/H"
        "CDAAtv74I0ZAnRhQqYDoDEsG4jmACAF7NQC2CWAigO4BoAzg8hZNbAKIuj+u95n/zz1XAnBugABbDYIgoAGwBwbJOkADcB0CIBIDAgAEkoChIQV4/fU0BXg7"
        "CwBSAd57D/qf/Ra29WMMgIsA0AAeDZQI/LzvZw8As/a1BCgFsCEANgFQD6CdHgFoQuf/lPeF/VFgQBIA9gUuNAQIAGQvoDNVB3R3YgAEADYDQ7sBEoAQAW4W"
        "GEgCMxWAPCBOloIAgPcYANwUANr/HIEIAKom+FkxoJpCMheMhYC98pcBQG8EohRQnAMEAiAAuJCo/5HyI/vjuUoKCARMFtBSjAgBAK5oby+QcZIAMBMQAyBE"
        "gKkCqJuCiJEQJwRkdYIwAO9mS4AF4L0PFQAKgb8TAGxlAGx1AVB3BxgRUJmgzAMsAD/5tleHAJMCwBqgs04B2plTABde2LIJFQDItY8AONcAcMF5fhAAswEy"
        "BJhzArAbqK8N6ga7wR3UARGQA/SO7QYYBcC9wEGDQgrghIDX8iiA7/93fQUwTcH3DACSAZKA9aYg3Ar8r7IATYBKBHhDQAHAFztY++pr9lvnAHAUCA2C2B6Q"
        "VoBW4QBwrm9/tF+SGmDyQFUI6EulxFyIJwHufRFkDtCbKgOwAvDdAPpsgHtNyMDh8d0g94RwVAHe9QsBBcB7hP0dGQSAVAEeBvY4BOzbu34PS/V+8sO/VQBV"
        "A3Szo2BK/q82AqDHAHkDuEnLHP7/47l//KMlwIYBIg24UBHQRA0JCwmwWYCITvCQEFSAHuFOQDQH6Bc6HgZmgsgy8PWMTuDbbwcJCABAIrCFAOC9rSQBqiA0"
        "YWCfAuAnqwCy7lML3xgAoCucBeSrT00CXaEHwS8EAFAJAHK98L0CwA8D/t6wbgZoBRAbAkACnOsCdBkgFMDuCGdngaEk0FcADcDwzMFwTwHeDhPgpAHvrwn7"
        "3xEB6fd1bm8YIrBnj0kFxc7Qvv1CAZzEH/7FAgBSAJsBdtYbwWYM2ABAxH/ofmznhgkwAFwIADDdQFwHSAWAWWCP6zIU4MZ8AAwiFCAnAKsRANE8kNufNycT"
        "8HekAAQCIhEwc0LCflr/E9/y2Ssj/09+IFAAdO1K1QDtdQ1gIoAPgOf+P5LmIqA3hS5oSSgA/795JYgBYEtQ94IwAME6MC8A/ukwAEDwkogVZQZg81sr34oT"
        "4IoAAmCrHwb03vAetvz3/8wUYO8+VQBQSQBSgGv8naDOsg1oI4AOAZ4A2PQ/C4BzsQbghvDl4GZR4f/2oR1BGQNcBbg+vB10k5ME9jt0AKijIctXJQPwFrc/"
        "MwDeivjfIeDv7/19awwBWw7KfSGmAPt/2hOoAj0FgMcB1CigrQFFBqAUoJkPQMz7mAFYDTYziWArA4A8NC7rgPZ+K6irrAN1IdihB6gDe2fXgfEqwJ8JylSA"
        "5VEA3gVDQXY8+C3p/LfYnyvfApaAgAsARsAh4Of9HADWDQh4n+UHAoBulAJ0linAFaAJYEKA7QE4ASAbAFcBdCHQqqVsBfGDJ2L65Eq7H4CmQrrjMjCYA9wQ"
        "rQJujYYAugpIUAB8U2gwDVQAvC8UIMv9HgB/jxFgJ8Z5CrD/5/U/79+/L7T8uQI0dS8GV7dBCFP3fEv3t+B7QOKsnxkBzuF+KAIgD+D/U7AQaNFEzoYxA3eJ"
        "q0H1a7o64+HXXndth2vRzbGgE3AjVQfcUsw/9+kje4H9QreGDx0MFWA4uiUE3BnuXRnubgfLuUBxZ7g1uOYhAFEOLABecxDNjOELZH5ijSCe/oWvFCjXWLwO"
        "4L8L0Ny8ARC3P5bR4v+rzdTTAsSDAk3xEwJNO3p2Lf10gLSi4pLiEsr6UM8G8PcC5LsBvQanvRmg3gtYznFYmWV/XrlywJ8zDXHxZ0jFunXvHfJ7AU3tiUBw"
        "IAQpgAwAQgCUApRRAGgJaAYkgClAi6ACgNFQJQFWAYgNwRupu+OlAvQNKcAQZbQCgKEQRwG89wJQGHiHUACtAyvfIi2oAe+ROwTiLoGteIdYK8DPe2MSwHMA"
        "eCIAbgR0FudBQAogb/3yU8Cc/nebAbIZxNrB/MBBE3VM7ErngIg5H6LOiAZygOtDu0F9k5NA2AsenqsP4N4Wbk+HBfSfDAEhAlwAMvMAsR3EcwCWBfwUrQLw"
        "tSBwGtB0AcRhoJYKgJYYgGT/UwrgbAkJANTdUXY0kLgrQu8Hdrgu3gggqgAzE+SfD/VPB3pVwGvOfcHLHQBWuQQ4q/+dt95JAYCiIKoAFAF72GYQqwL4r2AS"
        "2FxXAXgrSPQBr7wSzAKpSXAIwHl5FUARoCoBXAe0kvsBTcxBUacTpHuBJAA9MhXA6QOE7wny+gAj4xJgL4xeDS6LXk0D8NY7jv9zAfAeBgAi8CMkYI9uCu8T"
        "AOzjGvDTnigAXV0F8PqAsg0kASBrwD/mkAAYBJpBBbAhQA6FqJvknasiumcAcGh9AA+AjDLQAWBVBIC3/BgAAODpnkj5/my/6xJANIdDBIggwAHYvz8iARKA"
        "rnQOAPqAFxoAmjk5QI4U0IkB3n4Au1xalYGmE+TvBmgF6I5CQI9MBegb7wRiBRiaqxPovRiCU8C3w0XgWyrJDyf/LgNvhQjYShLAksD90gISgADo4u4E4Gkw"
        "EwLMSQCgAKnlHwTgPJQFiv0gDwCQA3RBhwMOLQfoF7wwOG8r2BKAAMAS8HaoCcAdnVUBxgDAIuAGAQkA3xXYF5IAlQT6e4EagHZuCPAmgc4tKwBOGSCPiDSR"
        "B0T4jpCjANeQ+4EdiD7QDb1zKMBt1C0xQ8M5QHAzaBUIAQiAt2n//znVEAN/9iZF/m4FwNEAeanUPpED7NsfDQF+CtDZHgr2QgDOAfMB8McIABeaKsDMhFzt"
        "JoHmMTkRA3q4OUBvZzPA2w70dgNvK/teAG4DIABwJWgRyO9+oREWgT+Hh4W2egDssQDsD0gAUgAYA8xA8BXgTrAwAPn87yQBqhEAysB2OAQ4OQChAD0yb4pK"
        "VoChngKEToY4bSBQBQgCVvt5YFncj0Xgz4E5gUApCADYnycEtO9MTIS7CnBBWQD4I1EHmk4QB+BCkwTYkRAnB7AABBQgshsUUoDbI9vBw9OSwNUoCaR2A2Do"
        "z0uA0wpG9WAwDUAA/BwF4Bp3M9BPAg+jAuBOEAoBF8ocwE8CAwpwHaEAvQ+1D4AUYOTwjCSQUoC3qWYQ4f0ByQy4ewF0IugGAQ5ATALUdrB7O2Dnzg4AFwIA"
        "qEZwzhSAUoCWRAhAQ2HXJCtA7/Cd0Zk5wJD8M4EoCdT+dzcD3hb+99w6IIcMOJtBdCLoVAJhAPjA2D6sAACAq50QwAFoedhCwLmREODkAF4VgC4N7lHWHCAQ"
        "AsgcYOTI/CHASwPfFgD8+ZAA+LOzG5iSBggA9nkAcN/z31gB3BAg34b5FULAeRlJoM0Bru5c5hyAvi42fyt4eHwsHDUCA0mgzAPepnw6IF8ugLeD4wR4AOxX"
        "vpe/94nPfhWAykANgLwYjm4Fl70M1FNhoBF0YbgTaK+NRgrgA3ADlQP0zcoBbg/nALHj4WA30AHAk4BEAP6ELJAKhAlwJGD9np+xBOzTCoBCQDf4TChuBB3e"
        "PsC54TLQ5gDtgAJQd8aikbDUHKBvSg4wJLYXQANgYsBqCgBLgRgAyQLgT6TlI2CrC8DPQAL2idivzQDgzwNcra+HxEkgmgeQAJxblk4g6gShowFWAa505sKv"
        "QVVA2kxgJAdIDQHDRw7PAgC8HElVASs1ABkK8KeI5SAAHxp1APhJKb9wvgAgvhtIN4Kawb2Ac/PvBZznnA6wAFxuAbjS7QReE1GA6/PnAK4C3J7jaBg5FLya"
        "a8AKC8BqRwDooD4gxf0xBOJpgAZAEbAPrP+fcRVAdQLFBbHtYAhohXKAMtSBfg7YDBAAt4NdBYA5gKcAPQIXRgcngsKNoCHu4VCiCiAVYDWPAitsFQBLwYD+"
        "WwD+lGKJBCAJwACo+u9nGwnsRJBzQ5g9GAY6ga1aUiNh+SeC6IEQowACAPmoMLgt0ChAd38svEfgpsCEKoB6NYa+HyBFAUAZqEpB8UlOgAYB+FOiZRBAZQHr"
        "5VyAUYCfVPCXf/z8k3MuAEiAuSLWHgzTVcAhZIFeBtBMzwO0sgMh7ciJoEAI8GcCIQCUAgRuCgyEgKwcABwLWI0U4G3VEV69MuJ/DsCAP6UbRUBUAtbvcbLA"
        "fTgPNH0ADwB7LuSKwzwU6h0OszcFCQBADnh1vAp0AeidQwEC8yDeDSHDR2btBUEAsAK8LSnQI+A0ANC/56cjkCQB/IGJfaEkQAgBBoAaCQMAmCqgZe5zYZkz"
        "oa0gAHwquB2+KtB9SDhSBWQpQPSOoDIAAG4H8EKAcP/b6hQACQDy/vnYcmuALwHr9zgxIAqATQLAdiA8HC7fAaTHgvOeDPIUgJ8NYwC0k3tB7fBdgdf8Sgpw"
        "W8b70e5dwREARBboALByNfuV4v/zCd8HGPAJCHaDeBWwT94WAWKALAHIEABPB9up0HbmfhB5OrhZs9DR0HNz+P889IJEKwnA5QIArgBXOn0g54KINAUow/Fw"
        "dFl0LgVY5YYAtv5XGv/TAUCJvuP7mAIkEQAVYB+uA2gFUJ2gLu4dYY4E6OPhgSzg3PQS0L8lxp4OlinAleaiQAuA/3JU8J7AMt0QMgS+H00rQPzlSFcBhIUA"
        "GMDX//mO//nX/2ktqgHZEgAUQMeAn/ch0wrQrVtXciDgStwMNsfDm+U+HXxu4Hi4igDiSWl5P4D1f2e3CvQfEO3otYFSQoC5IyzcBqDvCn7ttdibQczbywPu"
        "J/w/YAAR+P/zP//jd9D+g0FQBgLCAFCtYOKOIHNLoL0jilQAfDYkgoDrf0cAzNMxGoArOvsKgC6LDSpAtA/k3hYe3gq40+0DkOeCPACQAsQygAEy/p/vuJ/7"
        "XNi/yz/Y3ykEggR4APzIAABJwL59hAI418SpiYD2eDfAXBHTCt8S6d0QFHW/B4BOADUBTaJdAO/tQHxJVMK7YdGrYjOfjQMALCcjgD0cCle/XwYOUPUfEv//"
        "/Hfu/X/Hxhn4dw8BLw2gJQACQCUBFoBu/ouhnW0v8Ar/kqjQHSEkAVn+FxGglb0mTvcBvUvC4gCAy6JvDGwFeABkKkDWqYDl8JI41ghaQQYApAEDuPwPcLO/"
        "//x/fvfvrvcVA//OIkGGBLjdIPvG0L49OAa4AHTv7h4N8SXgCrMhqG8Kta/EnUcQYBg41/G+6/8LvOuim5izwXAejO4C6Kti0w+GGQBuy7wjKvJoFH02XDKQ"
        "AMAAaY7+/2fI/QoBJQLnZxLgArAHA/CTD4C4KbZbN/+WIPlinNkRhAD4pSB1TygHwF4TeJ7v/wtatoQ1oFUA4H/TCLKXA+jNoB4OAOF7Im8KAHB7vA0QA8Bo"
        "AH41bAXKAVZTAiD9f77j/7D7BQKKgPNDGhBIA9f/+LOu+4MK0L17d2o3oDM4H6q3BC8XV8W2cmLABeGrgs/15d92gHANeLm+K/gKMBPc3j0XosOAkoBrOyZt"
        "BjsAJE8DuI9HqyIAp4FQAQQAK6gcQCIwAKx/CMDvMvzPCfjd+QQAWWlgMgBd46eDrrDXxVOvxcREIHxVcDNwVTC6K7idOhcUuiDEVoLXep3AjJcjYyHArwID"
        "7wYG7woWAKzitnK1fx+MdT8XAGgx+Qdh4Hy0W5AUA9gTM3t07Y8AUF+ZV8P8HWH9bLBMAtqB9wK8IBC9Lhh7n7ouvlUrdVFoC1kF2Ati3LPB6tEImwa4V8Rk"
        "3A/ivhyadTY4+myc7QU4APAnZFeu9ghYOWDAIfhfEXB+dh7oAmBav/EQ0A2+HG7uilTXxOg88HLwYEQz6r5Y+VQMSgjPk7+Iy+LxU9ItTBnYrp1qBLdH9wR2"
        "6YpekFUh4FryoshAG6iveTy6X8Zm4J10CFD+xxvCOARoi/kfA/Afv0vxP48C/3G+VwlkxAChAPs8BdivTozuMw9HmjrA3Q5g+3JXmm6wfDKmJVEKXgAfDBHJ"
        "gHw16I+h90LQiyFiFkAlgdz/tAI4rwfKk0HX9iB7gSEC1PPxaW2AjHcDTRLwJgUAJ2AF7f4BufI/PxOMxwAfgJQQQF0UxdvBnfXxAPtqmA0C6KQ49WYYfjQK"
        "Px4o1j84GK7fDJIR4CIAgGkFyAsNu8LXI/E9ge57AfTz8RkpAEwCh3ubQWgkxH8+eERAAAYEBSDd/4KAsASQdYCnAPvN+gcKIG6LNScEzRlRdUBM5uWyEOAK"
        "YN8NjD8b5r4beJ7/dCSfMBVNAPNwnALgInhLnKkENQCSAHZJ3LUsB7iWngnLD8CgJADQy4EqCSBDAGdghRaBAWEBSHe/QCBZAvKEgO5wKMS9MJo/HWqzAA7A"
        "heK+MOLZ+PMiD0deEHg2sFWrVujVsBbC/7oKwM+HGgBUEuDdE+jeEugSwACI5oAGANUHpBTgdeL5WMvACFQUrlgpOBgwIAxAHgFIlIAMBdivbR9QgG4gCYBn"
        "RMWGkBwMkoUAu8gRPB2b/XToH6ngL9c/fEWe3QrK5IUrDL4m0p0MNwQICRAKcN21VDP4EAC4gwbgNWtuHvDm8uUhAPzlzwxVADkV4HfnHyoAVAhArYAu7oaA"
        "LARkIihfDwdR4IJmkaej+ePR/tvRdgzEpoAtOAMtRAi4qF2gEiT8z0MA1ICe9IshfTEArv9DVSDRCDIEvIYuC9T3wy53AOC2/PAJgCsB2TFgPX9JCKj+/n1W"
        "AVAI6G6HArp0IS8MlUFAA5D1fLyQ/PDz8RgAKQEtQA7Aw8BFXhJwTVcdBbrrLIApADwfHGgGuwBErggD0yDDUSPIEwHUEA4D4K1/BEA+93P7z6AE/D0AgPK/"
        "TgIcAK4zAJDT4YoAc2FcE3tS1Lwf1/KCgEkA/OWv4z/oBAsAWohr4oQEXCSsPf8wzYAONg2QCCgFuJbsBlKtIAFA+NlQby/QAQAQ8Pprb7zhS8Dy5SM0CezT"
        "cv55QBSAvAJAxoA/RxVgjwkBbidovygD+dMLzn4AeD60s7opQF0XdIUC4EJQChCZAECgyXnU8sdm179IAlswrysAgAh0YVeDd8H+NwAIBtw6gEoCJADRLgBT"
        "gDttChBUAOLWeGEDJADgGwMOZwQgY4AbAsgcYP9+LwmUCnDtdbAZ7CUB6OEAVgqyJLDFhS0uBDFARIFm9hEBbE3gyr+gmWfsP+fhX+UALVqIe+IvQta+/UUq"
        "DjAELAMdO3Znd8N36GgI0GlAz57UmxG6EdSn363uk3HopnApAcO0AvTiVwSFIXjttTdQRfjGAEQDaQiA3BHg31EzKN4L2vrjt+vNdUEqD9i3y0rArn27+HsB"
        "ytRt/E1DLwfwpwOyXg84jNYYmn4poHlT18z/+/GbAcRLAdxKiosS3woYyH5z69QL2zDxKfhwwIBeA0J2szBnCuB3+XMAHgPOP586M4qulEx9L0DlAN3NwyFd"
        "9X4AlgD9dkATNR2GY4B8RUR+ohTA/quz/kU0aAFMvhQB1j8gEbwTwRWgK/c0fzDiWhAGlNO9PPCWW25RL4b0C3SCtQCIFMBsBvUaNnx4VARQW+gN/mDECP57"
        "RBCEQ0sB4nUApQDy9YB9RgGABHAF6CAaqjINBG9Ie68H6TywiZoPtOeFMQWBECCd39KEf5QGRAEQEDAMeAAw7hcEdOUxoClw/7VUM8jvAyR3AXgS0AvcFKq8"
        "76UCbyAA3hjxxv9pAGJJIL8qTPve6wTJKuA6mQeq+XBWaYlm0DVgS0C9IsxLQQUA9z8f48My0NLXgCb6QnAd8uWXAhff/RoAiwD3fXMtA1fDx2I6CAkACtCD"
        "S4BY/sRVgbEk0K8BbB+g13BpI11zMwGZDjAAbDgIhILz/w8BsNXOBOJGgK0CDABcA7rBRBAOB3Y2ewIcgHZXWA1ohToCGAIh+S0ZAC1110fX/qgGbNYsCgB3"
        "vsBAMtABvRekQ4BGgOeBPWEWSLQCSm7td2umAoBGUK87DQFRCEaw3/LNoLj7B9z8p0MH4PykMkCXgb4CyL1AqADXmR0B2wu4BnSD1H0hVwoA1JT45ZaAVi2D"
        "1sSr+vTyl1C04BrQzAegBcoALiITAVYC6EejtAioMgAmAbgVxAHoF9gKdI+G6ydjhoM0YLhDwAjhfWYKgF5Z6//XBIDsA6jNYDIE7LMKoGOAzQK6oH1h0Q1g"
        "G/VN7GPiJhFoFQZAPDLlfEtBYGJBCxKA5i10AMCGo0CHph0QAdcqCVAEgCRQ+v+WEjMReDt5KuwODMAwCAClAwYAZTdH/S/qADwKfDjqwAwAXAWw6x+FAKEA"
        "3cE5UTQZoE6KtWshWsJX2ERAEhBUgSbI8dr/Olbw1Y+DQBP4l4uak4aejTP1nyUAS4ALgB4H8t8LHOopADsXMGw4spHqkxaDESPxs3E3Z/n/5pv/uylADxkC"
        "rtM7AloC0HCY0oD2EoB2NgoYEQhA0KSln/c3a6lyQlk5tAgCwHoQWQg0BQ0AhYCu/xEAN8kykDeC+mVNAwH/yzJQqsAw9SFNtwFGYgJ6hfx/s3L//4UcYN++"
        "wG4QVAC1JYAmQ65xxwM1AFfYPACqABUNrAK0AutfdwGEiRDQTAWCJjgnbN48g4CmqAeEAOiJkwAXgIj/LQDDevFPJgwMQ74XJkPCiBHs+yAHCHn/8ADwp0ML"
        "AQ4APTABznCYUwsyAOC1IbAktAS0Ak43U8StWkEpAO7nv1uoLz0AggRoBpqiLiAGoCeQAC7/YirYAWCQDQEkAAOHiVRgOP/E3T0sZiNGDLt5mAfAzQOA+w9L"
        "CMjVB9i3JxIC9jsAmKfEwXCYJYAjwADQNwcBFZDnxlRR0MpO+VgAWuF+QQvTDBQAWGvSrEWzFASaKgaa4kYwCgI3sN9GArj/WRgo6esC4F0O5QGQ5Xdosk0M"
        "oj52/v8NAH5G8yCeArADlj2ClcA1ngZwBZBbgyAM6K6AaA1p77e6UAJwYSsVACQDLWTzp2Uz2th+A3s4uFk2AnwjgBHQ2NkJgATcwAgwANwiNOCWEtMKJh6L"
        "usNJAYaxEMA+8pjaJ7g5YodhLyDHdrBWALAJCK0cO1p1HUgDxMG7ruDGGHteXBaDLXhL0BLgQmBMHvhupc8S6hSR7fuJ3p/ZQmyBvN9MvhytPst40DjKgLcZ"
        "5KYBuA5wARjkvBWlBkIlAsMUAHkQ6HUzZ+DmVAD+83BWgfEQ4AuACAH8bN11OAh0cw4JmH4QPyzUQvYD1AG+du0gAQCBVurEf6smol3cSgx9iTNgqvXr+D6y"
        "LcgZaOwgwBY//+AANO3gIOBUAkYBbhFBgCeB4NFo550I6f9hAgHmTZ4EUl4ePHgw/+CfwKvi/Edv7nVzL/Y7CsCvPg8QygH27z/Afu3zFAAgYDaF1EGxLs5T"
        "cle3by7HRNWp4St4JtAOEoA4aCUB4K+CSwRaaQB08ZcAANsYbmH3hRs3x1vDPgAdsQTwmwKkANyCACBngWwWwAHgGkCEAO76gfpV+V4D7d8G3nxzr05x5x96"
        "EhCZCiWHQvc4GQAJgJ8FdDNHBdG2oAKATwgZEbgCIQA4ECQ0YRi0kEliC4GA8T+QgOicQePGeDpAM9BcKUBTEgELgJKAW7gpAPyLIYbiJFD4Xy7rwdD1wvsD"
        "CWMgDLyZjwp04gqQDgA7FnYoM4GRFOBHCoADB/YHFKCHWwk4HcGr9XlRCUD7K9obDWiHKwLHmoirXxgCcsVLAFry9d8safkT0yGSAeH+5gIAy0CAAD0RIADw"
        "JcA2ASwC2uf98cp3/c8dL4RA2c1igCQHAIdzKjigAHtAF8gdCfMAINIA1BFkAMh7pNtfqe+RFKmAmw1YAFrwM7+XawCMNdPynzge5DLAMWiqFAAgYAkwQQBL"
        "AJ/+IULAUDcEaKf3R8433hd+52ND/Xvxry0BeQE4//BFAPpkEN4LDilAD6IbYPpB8Fn5qwUAqi98pSFAKQEBgZ4fYBO/jATMQDoAhAoIAwAoBAwBPV0ChADI"
        "KoATgNqAQ4eiRqD0vxD//lz2hxFrH86P9erPvM7/TAPgECQgx8kgc0WM7QMdCCqACwCvBe2b4vC0WPP2ti+s35Uy/hcItHMUQAPAz/34AJR9ThBx4DNwLQGA"
        "yQFcALwcYNiwO2Tw7z/Y137g+k6dOuk/KbuZ/c6SgP/IdTg0/9nAPXv2OFPhsCWoAcAEmH0hvSdgCWh+tby8UY0ItG9v00HFAUsIOAhXXC4KBKAAGAAV/y/X"
        "T5LwYWN/L8BtDF+ENwg7NG9qRgQ7gvlwFAN6+gC4KQA4EqT9f4dc+v295d9/4J04LOgfYD8yeGCngTfzauDm5EIw15ZwVAAIAPhFkXv2/MS6gXbly8FAPSnO"
        "ALg+QEA3JAG6I9AcbA511ipwJYwD8uVnnRo0gXLgAsCy/8KC3FaYbU2vdbIAkwQURwAw/h98B3Mq9zAHwFn//Qe2Ljy8lk5A/H6A99xL47/VCsAY+EkD8NMu"
        "bvt28S4Q+wQAwNuCthvQFRJgABA1oVKBK1E2II6R6T/bqcOeMjAQAPy2XD47otwRjv3miN9YO5LbUUcU9HbyQFMHFN/i9oGQAAw2AWCwSgJd//cfXnBMtarC"
        "qmmrzq0Os5OM1a1b96ST6lP2b579r/8n3f8+AG8FTwUwAL41AOgQIPy/i/lesMAU4Prre9BpALg5CGwOGwCwCsBsAAOgxsl5ftjOA6BJkxMT/e65HdmR2o7i"
        "dvQRja53sgADQMktUAJsEcjnwbUGDOYBQGl7/4HI+9waVamGXF+njvF9/fon1a9bt37M/o2wNACy7gjyANj67bf8YAjz/969e9m9wFYArAEANAHdzXyQHhO+"
        "BuwON7+6C0RAqICCgAuBvktAS0I7c9jzonaHE4CY/4866shjGl8LJcDEgL4GgNtvc9sAd4AIYPwvFQC6f3DjatX8pa8I4ADUjwNAEZAkAYFbwrIA+FYAsGvX"
        "T7vYe1G79u+iADBZANwV6AbujgIDIs3hmBAqCBQEnIAruWkArjTnytqhOjAPABn+/40DwNFHFPaGEgAAKIZ9oEG4DTCUu36o9r8BAC3/TncWVgoAUFcrQJkI"
        "+F9luycQHgeiAeARYNde5e+fKAAMAXhbCEwJgzDQvItDgJwUQBSIOx5FuxAoANOAFi3aIQCapAIQDwBHugKgY0BHnAaWSABupdoAxv9CAAYbG9jfK/4aVcb+"
        "5wCcJNY/I6BudgwggwBD4D+SCsDzwwJAAbBVArB3766ACQCu9xNBRYDdF+iKAEAE2Hkh4H81RcomiMyxsosc/ycDcES+AMAAOOrYxiQAtzgA3I5mAZT/aQD0"
        "mcEiKgKoxC8pCQgR8Lv/VZa7ggkAoABwBfg2GwA3DTAHBcDtMSoPUAA4CHD/C6d31n+ozBAAwM98ewKQAsARiQAcZe3o3xRe3wETYKqAPo4CDMEAaP/L6p7V"
        "9Wj5dxpcWKm6JwB1TOLPFKBu3TJJwL+xy+L/I3Bb+H/4F8b/OeHlIA3AtzwJjANAEOCLgALgGgKBzo4OCAHgX17U4iLBgQLgoosOBwC48CMUwMSAjgiAEqEA"
        "ci/AFQCeBMoMAAqADwCIANVtBAAA1K1bNgko4C2hwHsBv/OfjPhzOAVAAKzjn741/t+768svv9z7pQ+AIcCLA91QGBAAGAScSKBIkELQXgwQXdRc7h2aOz/A"
        "blAiALkDAPP/0UdVboyPiQMFEBLQH10LYDKAoYORDZQA2M5v/6LqVbH/q9vqv66whBhQnwYg/GLI+X8KCMBbUQC2SgC+/Hbvt7v2SId/iW2vAYBEAKaC3WRP"
        "CANAIOCUiAKAi9oL/wsFuMjeNnA4ADiSiABHM/NjQImQAA3A7f29zeChfgbgANCJRQBXAKQC1DUSUDchBpAEwFdjrAnv/+n8UAAgAYASIBWAScBeEQa+cgD4"
        "0gJgSwE/F+xmGWiOW8MCgC4BADprAPj9Aubel5whIKr/RAUg/V/+iEbXdnBiQMktCgARA5QEGAEYPFh0AgkA0M5PQeXqbgCoo/p+OWIAQUABfDkIvRrmvxwG"
        "/B8B4FsDwJf8F5f+vfwr/g0CACAB13ka0N0FQI+LSgi6hBgwADAVuAgHgSZpAOStABUAJgZ0BDGg5BYLgK4CbAQYSgQAqQAWgP5Fdat667+O8L0JAYcOgPeE"
        "YJL/yRCwVSrAl0FjAPT2Y4AXBbQIdOva3OwO4FAQYEAMkJAApIWAI/IDcLS0I2UM6GjuibmxxAIA9gK0AAyVGSAQAHlFTH/g/05DCgkBgApQV1NQPy8CJADn"
        "l8X/fwcpgALAEuDCABUgkAp2R33h5rYt5BBAYwAA0HZIAAT87wFQ/ogCNwaUlMAQQFwQK0oADwDgfxsBoP/rSM9rAFQhmFcECnL7nwRgPfvlVwHG7d+SCkBp"
        "wHXX0WGgKQKAYgCj0FzfM+QC0CIFgNQKwBeA8kdVaewWghCA/giAwUwCqAwAAMD936eoflUvACgAOAImApSBgII09wf9/x53PvtYv34rBcC32vnfyizg2y9l"
        "alCuY+/e11MEXBfQgOb2NjkNwTUhCAwAV4tKwNz5kgzAEWXLACUBRxb2xDGgRFcBffqoHNBUgUN4DMARQDUAEQADVQTA/qcByBsF0gBAl4Ih/0sA1jsA7Fi3"
        "41siC/gWKEDv3r3JGEA2BLp3a97V7g50NQBcE1QBBcDVHIDmwv0XyYvnmpQBgOT1z6zCEQU9EACiDlAAMAXoj9sAg3kS6GUAA/t3sv4vMREAr38DQF1s9XMR"
        "UJDgf/z2qAvAegXAx+s//njrjq07mBkAvvw2mAT27g2DQKAatCLQvJvtDJp0UGJAKYGZH1BBwN48mABAageABKD8USc27ehlgSUagNs5AbANNJRKAREAnTqp"
        "COCsf5v+WwTq5Sag4ND9b+zjrcz9WzUAO0AasGMHAQC3jFrAImABkKHABgMwQQwMA9A8DwDxCiBcASoAyh9ViCTgRnEnZPEtt4gqoL8AwASAoa7/HQCE//sX"
        "VqmeCIDWgIREQFFQkOV/1/3Y/+8B93/88Q5j6/gn4271zS92fPEl++YX7Bs+AFADiFSwQzdTEqrTIxiCLtfgEoFUgOYpAKRWgCH/V/gNrgOKAQD9mPf73w5u"
        "h+RZIAFA//5w6FdFACcDBACcbH1frx5XgfopIiAIqF/wp6j/3benXQDWIwA+dgDYIRf/DmRf8O9rAGAi0INOBa/TAHQzTQHAgKcEGgBTF3ICmqcDkLwHSAcA"
        "ZkfLGFCk74uFALAk0IYAmQRQAqAUQPq/hEWA6sT6twAAAuoJAurVTzQGgDstfD59H2ymABAAmHW/wzMGwA2eBoTrweu6CwCsCCgMunal4kEXNUGkCUAAtMgL"
        "QKACCAkAJ6BQSIAgoLhn8Y0KgFv6yE5wfwNAWAA0ACUlPAL4GQDaBmIAnGxSAEVA3fr10gGQdwmrR0XVVwP+TLqfAGCLIWDHDhcAwvUKgJ4agIAGYAIYALAr"
        "gHTgGo+CLniEDF78mwnAEYdSAUj/sxhwfQdXAoQC8DKQE2AUYDAtABYAEwGqE/4/2QHgZABAvTwKIA3cLvNn0mj/AwXYEVAAEgB2j05vH4FgPWiemOmOdQDk"
        "BMbEBJE9WujcQH4oAIT2AKH/y1fQMaDIA6AfBGCo9j8RASAAxTwCUAAwBEwI4M4/uR4IAkmZILNkAN7K9r+vADvyKYAfA661ACDPdzX1AGEcgKYdaAD4mf8I"
        "AIfQATIA6BhQxAkotgAICVADXoMGDhwyeODgwf4ukNoE6mSOfckI4CcAXAFO1gLAJaCekYB64lOaCpAABPUfE7COGb4FfrsWgUwAeI7MDlR1jBi6m7Mx+ltz"
        "/c5A6BondnjT/J2d6rbWJJoEHmoFIK3ibwo6inODRdqKi4tUMlgi47r7TADs+wlrrVZ/cVEnEAEgACcbBahXjwFQr55e+vWMJQGATxGGKEB/WePYOt+o70FD"
        "IeD6+MbQteKxZhsCusFMoFvXbpQSXNNUbR2zJ1/wKxSNIwpwePyvY0CRkAAVA4pLrALcPlAoAEsBSAVQJPRRKBQ3qlq9OiUAJ50sJYC7WhHAPtVVANRVn5MV"
        "IEkA0Pp/T/pSL/7t7INJgLDt2SFAXaxuIAglAgwDTkKH67yxUQAETgm48d3DLvp4MSQgFwB5MsDyFoAK5Qt7qhBgcoASuRnA/T9o0MAh2v3yKMiwcAhgEaB6"
        "IAEQpvx9cr0T6lGWSUBBdgrAPe8XgMr5xv+MgO07tqfnANL9hoCQCsieQA8AAJwc1u7H9WEUACUBJ/46FYD0f8UjC9iGkAGg2AHgdnr9OwrQydQAdWj/cwLq"
        "nFxPA3Ay9DukIQ2AuP99AIyY6/XP7OPteQG4IRAIejgigAHwdaAbkgMOQFO1c8QefcN5YFgBsjoAv0kLABwAEQNECCj2QwCrAoYMVF2AOzIBsBGgDiUAxu0n"
        "n3Ay9PwJSAPqHQIAbykA3sv0/3br/wAAn5tP5fg1Wi4AvYME9OCvdWP/w7EhJx7w+qBpV3PrYIcOV3coCwC51r8BoAIDQMUAXggWF/s5QH8VA4YOpRQA7ALy"
        "UYBCXAGcVAesf/5JefuEeieczJ1+wgnK+05EyAJgQC4AbDKnQoABQDGwfZ1hQX5bB4fP1e9ybFDC1QBEgJsJdEDdYYtBd58CO0DCrAMHoAMGgA4BZRoDJwWg"
        "QoVjbAzAAEj/M/fzMpAOAbgcsBHAKQGNaWefLAkI5AL10gGgij8EAM7n+RNh27dbCRAQcACEoz//fPt29K+ff75DA3CjGwR6Xx8uCDpc524RQAooAEyjmACg"
        "sQ9AWc4BhfzPY4BpBPR0AdCNoFgKYEOAjgBOALAEKK+fwK2e1oBkBOp6ALBXpz33v/XWmqD/2cf2TdtdW8c8/TkHwP0H9Q0BgE9A76AImFvFKAaUFgg9kAeM"
        "u1kAunTwCfABSK4Aj4wGAOn/ChUrVmQxQHQAlARwAG4xISCSA+KGQJ/C6tUiCQAAQBBQEwaBJAJiAFj3v7V5TcD/6zbxj89oAD7/3PO/NgnAjX4mGNKAjvYo"
        "OY2AyQ3l7qEFoGuXMgGQJwC4679iRR4DhASohyMxAAPpKiAWAYL+5zFArfxMAuoFARiAAFAErNGr/63NHIAPCfev27SJrf/PfAA2saX++fag/zUAkAC6INQM"
        "dOzRI7RV5FOgAZAMUArQ+MTDvgdoM0AOwNEnyjIgBECwD0RHACcDPBlJwAnK3ToI1BMc1KtXu3a92lkI1CnwBUADwH2/Zg372PyeUoAP1/kAMPP9TwQFGgBL"
        "AL03ZAhwAYghwCWgA3iUFBOQBEBZOwDK/xyBwp6yDtQAlEAAWBaYkgKUNK5Tzd8DROv/5BPMiq8pCahZUwJQs7YgoIGHAKwLIwC8pTu9m5kxCNjy/5D0Pw8B"
        "LgMbUwG4kQCAigQ+AOhmEQ+BDiIVAAB0iAFwSHuATgSQ/j+Wx4AwAAPjEcBuBFWp4wNAEiAB4L6vyQmoyUFgGlC7dgMKAQPAcQ4AK1cqAkCrXwHwIe1+rgC+"
        "BiQAcJNPQKQeIABAMuCwoOcH0hTgUKcAff+LGFAEYoAPwBB83Z8iAANQ0qhqHZMA0hnAyUb4ueM5AdJYBKhZs4EgQCDQgGPQwLBQX4WD4wrY/aK9BrgArHH8"
        "v3nNhx+6AGyK+F8B8FkEAHZs2hBwo0PA9T4CAQCkEOgK0W4faQA6WgXokA5AaBP4yIQKUBNQ8VgZAywAJSgHQH2AYerCRwxASUlR3WrRCoDX/jr5E24//oSa"
        "x/M/a3ME2KfaDTgADRr4BCgOjmuEAFhJAMAI+JAB4Gf/1v8iBHwGHP7Zxs98/3/mAGA04MYbbvRVwAXA7QwFYBD+v5btHjIIrnUAaEoDUIYOQDADqGjs2KMK"
        "0gEICICKAFnrX0V+YVoAagrns08cAcFAvQbauOcbQABujgHA1/+HHwIANgnfW/ezD23bEQD22/Kf9L9/ZhSAIiDQFejoNweDFPANZAWACAIZCnAo54Dg+i8P"
        "ATjm2PKNYB3oATAkPAxiI0CBjQC2AnBKAG7H18RWW/7BCGC+Zwg08ExrAQOAmXL/iJV0BGDqvwYqv/5QAHwGPW0B+Myz7Z+p7yoAbBRAGgAB6I0BSJOB69iD"
        "3gwA9uvajpyAnAAcegXA/M+skogBOAfoYwFwygA/AvBx4Gp1qD1ALwJYAmqrz7WlBigEahMISA4gACO0AqzxBGDTGrP6N7n2GWUbP4ubBgAwQGaD5vRQR7xX"
        "eH08EPDNIwFA944sCpgQ0JQ/99DcASDnXYDRFpBJARkBxx5dYAEoVgpgARg4MBoBWstRgDrhFjCMACccrwmoLTxfQyg/13+VA4QIwACMGEAGAAHApnVw3Wf5"
        "PwcANg7QJeH1cpeoo9cfuj4TAG7d7XSZeO3DU4AyXwQQrgDE+ucxAJQBQgFugQDE20DFIgJUqUtlgCfp5S/9fzwAgGf9NXQGUFssf+n8kAgAAEbMmkVnAIwA"
        "BkDYPtt0SApwE0kAjAS9HQWAFEAMwF+u1QDA+UIxL8jeepAAHHFYp8BEAoAJQDFAKIAGgOoFD/QUgEeA6pH1r/VfAnD88Syjqy2Na0BNEfxr17bLnyTg7EZX"
        "cQJG8PVPASAYYE6OAUCJwIZNOQCgCcDZAA2ATAq040GGwK5tJwAQr/0gAA6tAigfqACkAlQ6GtQBRSVuEjBwSKwP3FpGgDoJFYB0f83j6jc6rp4ioEaN2jXU"
        "uo9GAA0AC/8jAgBsFv6PAcDc6Xl701rxrU2JANDVAAoEAoDe12eaooEB0ONayQCYME4AINdB4FAFoABAMcAHILoRUCwjgD8FSvhfAlCtUUFVDQAnQK97IAK1"
        "KQBECBgh/D+L8P9G4f+4AmwiAdgUBaD4pptoDQi0BjumeB/uHXAArs0CIN8e4JEnVkD+P9rdA0T+P/bYYyrbGFCUAgCoAVqXdOI1QGz92wyQpwD1qhQAAGrX"
        "qA0IqB0KABqAXiEA1m7euFF4eG2G/3E5uOnTtZ/aBEGRsMlRgL43hRi4gUCgIywLemepgASgBwgCGgDx4lciAE4FwK4BrXxkQgVYUfmfx4AbIAC2DOgfEwAJ"
        "QHFWBDgBlgBcAQoLqjRQ7m+gCNAIYKef06ChA8AIEoC1a9duFBYG4FNSBD4VAHzq/MAmKAlMAfqmaIAJBB17YwKyGGCtY60BWAIgAPk6QEcfUXDib4IAeOv/"
        "WB0DAgAMjG4Fty7uoyLASeFdQKP/PAWoV1hQ1QiALP6153EJcE6Dc5g1aNiQfdXgNJEDKP/Pnu0CsFb5PwjAp9rF0P/M1vJP/N8+3aR/5NNNoHckAAhrgI9A"
        "x95OWRCnQG0exQHIWQEyAAqOKJ/hfwjAscdWaaxjQAwA/qU7D1zkRICToxng8TVrV2vUuFE1s+41AOco159TWztffGb+P6fhOQ0ZAwaAWdwgAGvXZisA8+2n"
        "yrvS9fzXpwYAa+bnNkkoNnEA+vbNoQIYAKMEvUMUuAB09AE4ogwA/CaxAjhWSUDBjVABSmAdiPIArwtYxMaBkysA1gRgKUBTDkCN2kDxOQK1tOu518WfRgYY"
        "AA0ZAIyAWdKMAqxF/ucIrA0sf+nOTz1b+2nY+H9brpg/qh4VAYRAb3GY9AaPgeslBX5+IDePrnUIiAOQcRcgywEKyx+V3QI0AFRiMQApQAnqBDn+dwDQNUBG"
        "B0AFgJo1qxYUSQBqIAKs35U1FJ8biN/nCAVgBCAA+OqX/jcAYAX41Kz9sJNjAHBTAHAG0giQp4lvcBmQXue9wt6SBQxAWAJOzH8OiAHQ5MQjQ1OARACoVInF"
        "gGIIAO4FD4wMg7Vm7kxY/7ICZAAcX7uwcaPjGAA1atRAAb+WdrghoGFDzUHDcyQAVxkAOAFrgWkANq4lFv+nm4IIfJIOgEsA7g0bCPRRMoqB3sQskXyRpIfb"
        "DIoAkLkHyAFopJKA8oiAkP8rVS5feCOlAK4EeAAUd8IRICMDrFnzuEaNBQC1+C9b853jWEMp/MY8AOYhADaSAHyabZ+s/SQZAJ8AZIqBnqAwlFoQZgBuH5MS"
        "QAGQsAf4m0ZNCn5Tnp4C9QOABKBRcQwAkADiCFDcSUQA7xwQ0QHg/q9Ru2pBU6UAtRgBtU3Ch3yvnA8ZIEKA1n+oANyhwPsh735SJgCiGqBHhnqi5sANMSUQ"
        "HUMEwLV5AaBbgAyAwvLJFUAlbsdWbVwMAChxFSDgf5YDNKp2Er0HcALMADkAfPOndpWCosL6HIBa0iQAMtAD8ffMASAQAj5hDtXu/+SToPuFiR/gAMif+yQB"
        "AB8BXwV63uBYb3m0OMDB9fZJGiINzAIgMAXIATjxyPKhDOAYBIDwf6XKFVQMKCpGAMAYQAlASWH10DkQvwKoyQN/YdPC+rVqa/8LAhpYz8s/z84GYN48KgR8"
        "snEtU4FN2sUR9ytjP4/+/okRiE/kbwcAnwCXAXaY9MYbItab2jtQ+wIpAKTsAf6mfmGTRr8p71aAFcICwABQMSAAgPM4qBYA1gWqWjetAmD5X40abCeosLFQ"
        "gFq1WOWnEHBWfooCzGMGANhg6sC1em1rL2LFx+4nAFDi8KnWBQbArVkI3AhDAQfA3SuiMDB7Bz11SwingToLdABIugvwNycWNik4snxKBVBJWeVK1WQMMAB4"
        "MYA8EVjMI0DmHoBc/0wAGlQtaOwBUKuWA4ArAKezj1PdJBABYBsB2qGffkLbxhQAgLkKQPUEWC5gCTAHSaJCYCOCBaAHSgL0dgAGIO0cEAegsMLR8T1ADECl"
        "yhULbwIAuI0A2v8sAqD4f1K4BXS8CAAMgKLGhfWOqwXsHA1Aw5Cdzn4RAMwLAxBwv8gSNiJjPy+/GQKgxFUAIQJ9A5HgJgOA1IF4NJAAsN6RRAClgSQAiVOA"
        "R57IHl0/8ajwFKDv/0pVKhRABfCTACoDLO7PaoCkPUDuf0bAcccVNmUA1MIAnMN+NzyHlv6Gp58uJIAAYCkVAyIreiNlS/1v+QDcmkSAZKDnja7FCJCt4549"
        "fQA6ZAIQPgfEAWBJQAUyAFQE/gcCULnSiSIGRAHw7ghjEaDuSVk94BNqygyQA8BSAA6AkP/aFgCW9wUF4HRmp50OAZitAFhqENiQCcDGgC2lv81DhfjEAbjV"
        "1wAyEoi6sKdbG8YpkHsHjICeioBkAGLPAXEACo6sQO0B0v5nAFQ+prCEAqB/xP2dCk+qc1K8A4QqAJECNC5sAOO/AuCcs88+m9B+6X9mGQBsjAOwcWNOAIxJ"
        "AAgRoAm4iVAAol1kTxn1LjIA9KRiAATgN6nnwI7iABRWPJraA6ADAPO/igH6nsA+gID+6HFIUAP0ZzVAbA9QVwA1pP9rNGA7QY2bMgBq4fzvbOF/H4HTrcUB"
        "sAQsFevW5HobP8lwcCIAt5KBgKoJehKlYQgGoADCiBiQDQAxBHhU1UKbBET2AKH/eQwoKi6yF0X2gXdEkv7nh8JNBEhY/zVqHF+DRQAEwDl2/VMISOefQQMw"
        "jwoBS5V2b0y0bAD69bv11lsDKnCTT0BPsjsQJkBeRKkA6AlbAS4A6edAjqrC/N+4QCQBWS1AWQNyAKocy2MADQB9S2inxnXrJPj/eO1/mQIUFdau5VWA1v+Q"
        "gdMbZgCw1ACwASnAxo2/AgBpuUDPcI+IjAfqJlKrAU4vyACQ7v/yR1Vm3ZbGBUdVSKsAKkuTMaCo2I8B2P2gBihUEeCkQAEIADhepgBNCxkANQwAav2f467/"
        "02D4FwhkArDBOjQHABuWbsgGoN+t/YIa4BHQk+gReCCAU0Zq99AlwCQBGoAcdwGWP/pYDkDhMWoLKCsD1ACIGGAUICQBnYAV6AhwcnwPUAlAA74RwABwlz/0"
        "/9kKgNO4mQhwxhm/jwHwwQccgA3Eit5wGAC4zWqAIICiIAwAJQVwvtwDwFOA3+S+C/boY5j7eRJQoXxw/bsZgI4BRgEYAZkRoH4dfw8QnAMye4DaahVKAGoD"
        "AM62AAjvn8Y/hPf5LwkA+0UpwDwEgBAB41DOg/zmhm0bgNlv86+38Z+3CcTGbSQAzPr1Q5GAVoIIAI4mgK1EvXlExIAEAI6KAMCSgIrJCYAAoGIBBqBP1P2t"
        "WQSoHx4CPt7uAdYwKQCfcUIA1KIAOO00sP4VA5QCgF7QB2uVU5cKJdiWZhIA4PZtdAiQ7u/Xh04CcBDIBAAJwI03FEH3oxCQAEDgHNjRFSUARyf437q/iowB"
        "xZaATtEAwEYBFAAnpVQAMgUAAJzjBgCh/mcrATgd+1+FANAK1BqwVAHwAdeBDz6YtyGfRX+eaUc5/f8Z1or1L9LYhXv8zsWeqVYkf3csAs8P2IlAvhn0m5x3"
        "AZbnAAirRJwEjQgAI6CwuMgeEuoUsNbCilqbCBCrAEAEECkAB/PsBjAB9DNA5f7TMABt2rQRDFw1Y9YswIEWA2Wz5y3lVCxdyuHgX83jX82TH54tFT8/T/70"
        "Uv2fQpM5gLQ+TAP69rm1T9+ADggrvinR1A6SuosYSAARAnLeBXh0BZEDND7xqIqBPcBj3fUv/F+VxwCrAOLuj2ACWMzGgetn7gHCDICnAFwBNADa/+e4FYAb"
        "ADgCvgIYCWAasFRoALd5H+QSgEzFKFdym7V+OBUgOwPiHEGgTRjsHMqGAFkHcAByvQcjmj+iCmhccGRFugKoRPq/SpXK9YtgCPDTQCICJOwBSqtdq35jEQIK"
        "qjYgSgBdAEgATkchwFQBVAhYKrJAaRtyh4ClIfVXZgGQSnArAoDoDioABAJ9UwG4EQDQ0wOgDDeBKADKV8yoALD/GQGFxSAL7OQSgCJBUf06J7s7ACdH1j+P"
        "ACIJLPgtAMDrAJ7mZQDc/1EAlloCkhTgA/WRWwEIEfBUoNh0iVWruG8KADcmA5B2FyB3P9t1qVI+IwEw/pcEsBiAAHBigBsB6kbPAdVUQyBaABr8FgJAZoDa"
        "/67+hwHQISAKAPsWFwf+yyiF+J5UjA8yALgdAXCbS4BTGhQ7ewUyOegbxEDvHloAel4Lk0EHgMS7AAsEAI0bHXUMPQXsVwASABYDik0MEA8BhNa/jQBpAUCM"
        "A1oAnD2Ahtj/zvqnFQAQsHTpKxAA7Wjj74jNkz9ppSEDAEaArwK30gD0JfcO3LJRAwAywWtTAIjdBXi0AIB3g48JT4H5AUDEgBJHAhQEnVz/8wgQnwKswacA"
        "rQKwEwEGALcFHPM/UoAZCQCkeR4B8IGVBkXBBwaA2293EKBUoK+BIAsAt3PQUzcFet5ASkAAgPhdgEcrBSisEN0D9BSgStVjQR2g3W8+wVKwhEeA+B7g8TVr"
        "yD0AUQHoCAABOJuoAEn/n5qpAK/QDs0LAGRBQMABYHaba/2ISHBrJgBE87hYd4phKRgEIO0uwApHF8gmQuGJ5VNaQAAAGAM6Ray1iAAn01eBHO+2gNgpoBoY"
        "gGAHgKoAzjj1VEoBMAGvHm4ApCkAAgjceqvHQCoAWgSK9V4BP1OgLQRA4l2AFY5SAMgkILMFbP1ftWoVEwN4ClAS9H9R/ep1A3cB2j0A2AOo1YClAE0RAKgD"
        "cJruAPjx3wcAZIG6d8Oc9eqvCYCHgG4Q3drPAeDWvnlEoNjuFlkAetIApN4FWNEAwJOAQAZYmRKAqtVADAj7XxwJrHty2hSIigC1eArQtAgBADPA0+gW0Bl8"
        "I4gGACkAkwBmH7w679Usl6MfeDUVgNsoEaCqwuK+5PRQEIFiOFAaByD5PTD2HKACoPCYUAVIr/+qMAZEIkCxjgBmD/CEk9FVcK7/VQpQBAFA/j+b7gDIBAAA"
        "MCMIwCs8CsQBeFV4n//Yq3kBIFWgn0bAMtBXTBEHdwypziElASoGBADIug3eAtD4xPLHxCuAKg4AOgZEs4Bidii8el16BFgCUEOmgAaA2rWrsghQFAZAbwER"
        "LYAgAJgAkQc4ALxqTfhdeN789QP5869qUXg1GwDcE+gnAgHqEPZVM4S3JuqA3TugAOhAApD5GgADoKlJAo6NJoAeANWIOsDLAFgEQP73MkBn/fOTgCwF4MYg"
        "kAAkVQA8BTj11FOjCmAA4BogHQodn2Hz0N98BlwAiEgAGejXxwBAlIiE3QIB6OkB0MECkH4XIACgacHRx0YzQE8AqlVuZC4M7BQGgEWAyF2AbguICcBx8i5C"
        "DkCj38YqANL/HgBEDOAAvPLKPOHGZHtl3ivEdwEHDIBBGQj0Qwlhya1ebRCLB7eYW8hwElDkA5B+GTR7Fl4rQGGlitl7QMD/3FQMKC4JJIGtvQgQOAdkMwDZ"
        "B4YA0HuAXgGo/B8FYJ4HwAeHCAAIGiQAdD4oZYADQCCAFQHwUHxL31sIAkwM0ABk7AG474E2tUnAsUkBwLi/WiUVA4o7BQjgEaBO3eBVMDX9DJAFgLMLrQKc"
        "ZgHAe4B+C+hUDcApSQBEHfqK90/q518h/1FauU6DhKUwIGJBiV8c0hhoBWAAAAR8AI44Mtdt4GIExALQtOCoSskVgBMDQlVgMY8A9VKmQI3/TQqgAYjsAZ5m"
        "9f9UC4BSgIws8BUIAHMvR0I7mLZ56mdCpgFIkwELQL9+/ahOkceAAuAWLw2wCnBknvegKrgKUFAh7H/YAwZWrbA4FgJYBGjNDoQkdwCE+6uqFEABgDLAwBTg"
        "6aeyYXBfAbIBeCXsbhoAZK9iHsr1H6QJ8CGgAoGYILrNjhHF1EADcEsMgCOOzPEciBSAY45spP3PtoQrprSAof8rRZMANg3Gx4Fz+V90ATQAjRuxyi97D1B3"
        "AJRZAGZ4ACxZusQgMO+VfBb+eReAQXQycDsBgNssDAkCAOAWFwCZBXaUAByZ/B6QVICjLACNG5WvlFgBmhgghwLoscDWTAA6sQMhsbsAa/gRoFYhAEAqQMOz"
        "M/xvQ8DvIQDEOKAFgE315fL/0ixgyvUfMiSiAbxD6AEAq0MXAcRCn7633lKiAFAEuJUgBuCoI5NeBEYAFBxdKUcFwPxfrWp9834MPRCKUwBvD7Am2AOU/ufT"
        "YBCAhmQF4HWA7PrnALQNKgDTgCVlBmBpNgAWAToXQAwYAFSnEH0tfS+VQWqAAAAGASwBHTtwAJJbgOomEARA4THpFQD3PydAxwCPAL7+2eQz3Qb0BKCWWP+1"
        "YQTgANRXIcDJAIMloJAABYAjAfM8AsoAwNJsAIYMAhCQocAwUHJbsEQ0JlBgXSP2IRWAE1AiASj2AUh+D8y+CA0AaHxixUqpFQBf/9WqVTeFoEuAnAdnRWD0"
        "LsCajv7XdgBocPY5xDkgbKc6/oc5ACEBSwwAszMcWjYFEAhkyYDMB0gAQlrAogC7jccEgZISAYBggP9/VkQBorfBIwCa8iQgYw8QA1CtSiPwilix2QEWBQBb"
        "/ywC1I3cBQgAsMfACxEAxCbwaVEAkAJAAGZbAJZAAJYp/y0znma/1ceyZfqD/Sz7+WXL4gAMZb8QA7eHCOAI0ACQPYPbBACsS3iLzgJKbrqxWEkAACDPi8AK"
        "gBNtBGhaUL5Swh4Q8H+1qnUb2zSwWHq/tfjEjH3PAHBCSgXAu0CNGlsAChvwHCB7DxCsfwFAGwyAmwUgAKRLlwnj32Wf+BfLnFMfy/jPw7/y/4QAwCUgFgnc"
        "GcIoBeywSUmffn1NEAAA9PQASHoR2gOAIVD52NQEQAFQrYpNAgQCLPEv5uW/BIDNgsTuAkQt4Nq4CJQAuFsA9B4gFAABQNu2RAywEsAQWKIAWKZ8z5zOfok/"
        "JALLsC1dtmT2EvhX8eNCH/ivV5YuYwAMZTZkqEEgi4GSYIsgCECfvjIKlDAEeCVYXGwB6GgASHkPTI8AlocA8CQgtQKUVr2yOiXKrTX/rY6D8eXPUoDqodvA"
        "a7o9QAVA1UIMQEMwBhqoAEAL4PfZACxZoghYMhsv82VL0cJfttSRAQYA/uFl4Cc5CBIAYa4K3E5mAyWwQrw9DYA+fWQMEJO4NxajJIBSgPCDgBQAHQqOrhyd"
        "AkMVgIwBKAnQi79Yrn9YBJ6Q3QOGfWAJQEPbAaIzQCcCQABmeEnAYkAAB2CJWe5qvbPYwL5eIj7YD4iPZfJjiVCAJUvQz2s14DKwdBkD4A5MgFsWDgoBQPYJ"
        "HABuQwAIAlgeKCSgSBJAKEDme1AOAIUVwx2AKv7651ZHnBL1ERCnXwuq1U3bA7QpQBEGIL4HfCpw/++l/xUAbSEAc4ECLJ5nATCLe+mSBJvtfWcp0gEOwB0G"
        "AQXBIMwA0oGS26N2G+4f9uN7BxyBvgYA9f/lFoCjUlvA9hxgBQhA08Kqx4YqgKq0/6vzToAFQK1+WQO0LrJ9YPIuQDsDoO4ChCkABwDuAQZKQFQAAADa2ixw"
        "rgJg8Wzm/sWLgQIwFy5JNgIAjhD7H5E5Qbn+g+9ACAyhERiUCIDbQe7DN4/6aA0osQTIEFCkAUjYAwTnwBEAvBCsnFwB6CTAKIBY+HL5uylAvAIwdwGec3ah"
        "B4DXAz4NjgGf6gQAZgqAGToJmKsVYLYEQBMwd0k+mx35N0bBknL971A2NBoJTDRIA8AyIHYPEQAlQAGKiiQASRWgvQuwYhUIQMcCAUDl7BaQVQD4lihf/sVi"
        "+TP/gxQA+78GvQfA/W/6wBKA02J7gGfQ/v89UoAZIARoABaXDYCsn+cKEERgkFMZcgToAZIQBKJ1bAkAAKibGqQCJFWA4CRwxcqNm8IYENgDDANQra66KsKW"
        "Avr/Ta01ACdkTQHWcncCtQJknQM71UsBXABmMgWwQUDbrwPAHXf6BNjWgIdAH+7YQWUEABJQ1NMCkLQHCA4CV6xcKAFoyn+zywaPqZxcAQgAVBKgCDCrX5jq"
        "AsTPgYKrgBkArbECRA8Cn076XwPQdoYCgPtfawDw/68AwJ3M7iBUAISCIRCAUIsogEDJbbeBLMCXAEcBEl6ENQDIi2bYbx4DcgQABkCdKgXa3zYVFH9rXRi/"
        "C9Bd/xyBQqgArTUAZAfg1DPAHvDvgWkAjAJIwxKwOObQl5e8/DL7jEz8/MuZANwBGBiKzIegj5cWDNIfUhkwHf1LRC1AAVCsATgqVwVgFEB5nwlAx8JjKqdn"
        "gFwA6lQFlRuHwKzhTm4ECOwBghQA/085AJwWAeDUCAAzNQCLEACL5y4GHl8CHL7EfIIA8J9fHAVg4J2SgDsIFfB1YAgG4Hbxa5D2uugd3X47qhtLTEuoj1MH"
        "EACQ54CIm6COqSQBkAw0bVpYrVK6/jP/V69eDSZuCAUFQPAuwBqO/3EEsAqQvQcQUYAZMzUAXAMWWQIUAMbDi8XHYsqWLOb/Mld8dnXh5ZcxANJoBhwd6D8o"
        "yzABnfqHACiKAhDIAGkAmjaqWCWWAVZz/V+9TrXCYpqARtXrodvAT/AqgFr4OZizC1tjBfhtdAqM9r8BoK0LwEIKAObRxWk2V39hKFisBENiAAEIyoC1oUP6"
        "D5JKkICBDAH9b+9/m80DowqQ6H8PAHYaq0IVR//DFYCwuiAJQAJQWDdzD7BGLXgT5NkNsJa0LvhtZP17LeAAAJoABcAi5FAGQLLNJb4HtOBlBsDwO0MMUErQ"
        "3zaKhgzJQECEAAZAf5sGxAA4OqkC4MdAGAAdoQIUFaZngBIANwkwKYAYBwzfBegGABYBnP8hA8Dp1EUgIQEQALTxAZBpALPDCYBRBCYDAoDhNAAcAScdYAoA"
        "C0SVGgwJMyAUgGkAUoCSLACy3wPjZ/FBCGh64rG5/F+9TnU6CRApQOwuQB8AlAIoAOiD4HAPUKz9UxEAqA4EACxaBAiYuzifxX6eZwfleg3ndmdIBZz2gAVg"
        "KKZA54ieCHTiAPAo0IeOARaA6BSYexdgYcemEAAZA1IzQA5Anep0EtCoWr2Ts84B4vcgCkMAnO5fBudsAlv3uwAABZi7EBJwOAHgxgAYSSBwJwZAMCA+cQBQ"
        "VoBtkNs+ur3T7QoAXwKwAqR1AJT/jyksMgCw/xEWA46tktYB0P6vW5VMAgrr18la/xiAs91QwgGgzwFFMkCgAL4ELIQEHHYABjIASARcHbgDACBGSFBq4DOh"
        "RKCTbAeIjSGTBJT4CnB0agVAAcCqrxMrxaYAHf9LAMgcsHq9E8J3AdZwOkBEBAAAuOeAIgmAVIA2cQBELpgTgEUpCsBsOKkCHgND72AA3BGoEH0xYP7vr0JA"
        "fx0EfACOTqsAjqEAKCrSkZwVgtEpMMf/LATUJ1OAKvViAcDxP1eAwhQAohUgCQCKAZqARdkO9QBYlKUAI6UN1+YwgJpELAz0H+qUBp4NAbvKTAEYBAKA/v0B"
        "ACUuAKkVgASgUkUOgD6Lx2NAcUHFHBmgsJMK6RQgcheg9yDkOW4RaAGIV4C4CRRXAAzAojzuFz+/KFMBhg+n3S+dz/0/eDD/GDx08JD+g8Wfg4cO4R9C+8M6"
        "MGjQQHMV5239QQgAAPzm6FgGEHgPjANQBABgwTtzCsTxf92qRBbYuP5xsbsAa7gA4J1ACEBmBwD5HwJgJQAioBmYuyifZf18uU69uA3sNZD/5p96ES9pojeV"
        "cpkYuRd3svnbAEUWAHL9lw+/CF1R3cnXVH2wT/UrZe8BYgAKirxKsPC4k2N3AdZyHwT0ASgsEgB454BOPzWYAZ4iQ8ClbaS1betyoI2jMGNuPsv6+XK9VAQw"
        "MnCnnw2yX3JqYPAdg9n8wOA7hAoMHcy1nquBlATxF1kiMnlQGjCw08BBmiMvBBRrAHJVAByACkYBmur/ny+oWDW1ApARoFojsguQdQ4IEXC2LQIvvZR/Ugrg"
        "7wGeQe0B6/WvFaCN63mgAEoDZh5uBVAAGBsezAckDP3vSDPTORzI4sCg/iIL4HmgWwg6AISGgJy7ACuYhWcAKKycJwCwt0Dq1PeTAAAAeQ7EloDyJsDTBESX"
        "8t+X8t/sU2ulALFzQD4BfhIIs0AAwFyRCRxGAIaN9MwoAQHA4P5+beBWCqaFyBWg/8AhA5kIyDTwNqcXJAHIrgC91wDKmyLeAND4xMopHSCdAZ50Ut3qhcRO"
        "UOwuwFrug5CqCOS+b936UuF/DsDpOfaAogqAAVhYlhxgZhkAUBFhJBUS7ugfrBF9DeARgQMwREeBTACcBCD0InDlCj4ARQXHVE2sAIX/T6rvt4IK6x0XuQsQ"
        "5oD6MmAeAdiqL+JTpZdqBTg9ZwaYlARyABbmDwEzs0PAa+zXyJAOeIFgoJsdxMOABmCQSQNiAJRPqQA4AOX9Nl5x4bFVkytAbnWreRl8oS4C41OA1v/1me+F"
        "85n3JQI+ACn+z8oBFAH5AVg4c2GWArzGbeTIOAMWg4F30nYHhcJg3jnkCeFAmwhGAMjeA4oAUNS4enj9ewmACAHefpBuAyXsAXBrKCIAd7wRAMaBAwCeAjyV"
        "9j+zVADiDl3o/I0DsDABgJAKQB3gDAy/cyCVGQRpYAAMlgAMdAAokadwIADJ/qcBKGpUKasCqAMBOPmkuoV0GyhwF6AHwDm/LZTir4wKAc4e8KlUAsDtTBIA"
        "Nw9caFa09ioPDDGbif7G/7OF4j9yAZAMvEYxIJTANIulAgwfngDBHbx7xBtHAgBLACoEKQAqhF8ErhQGoLjg2Ow9QOt/IgboNlDgLkD/SeAGjaX0AwKKfAWI"
        "7wH4AATrQADAwlSbGfk3/j/DAHj9NcsAKQTDAQHDeykluJOuEty9JAbAUAeAPmkAxN4DoxWgsGqVtA6AsvruflChLQCiMwDn6AjQSPn/Uv2nDgFJe4C6BxgD"
        "YKavAAvz+D8KADcMQDAYDB+pNw0HwpgQ6BwBCoQCMA0wBJhmkAdAcgBgABxN7uWCGBAB4CRFwMl13VaQ7AJEboLg/V+1B6BSALD+L23t5gCZe4DWzsoEQCEw"
        "U63cwwrA6xiAQEoodaCXlxgqEmgOROcwEgMsAKkVQBgAFgOqpVWA6kFQtxUkcsCo/8GTsOwioIY8BYAICCWAISCq/79PAWAmAUAeSwGAEfC6IwOBpJBBIBUA"
        "pYeOIqCiQQIweHAoBjAAyme3AN27QKscXVBCbeanVoCaAKcVxHPA2F2A+D3Qhqc1urQ19D8IAYl7gKe4SaA7E+JLwOEH4HVlSaFg5MheulfM00MXgzstBw4A"
        "gweCSpAAoHyOABACgHmwcrWkCpCXAMz/fD+oKZwGOg5OAQXOAZkH4ZwIQADgTAH66//3tAIgABYcEgAvznwxFQCPADon7AXKA8mB6RpqGvSAEYdgWK9hw3IB"
        "EN4DBDcBBQDQMYCqAOo4CcDJLgDsUN9xNcVFADWdq8Bq8wqwNk4AxE1whTEAzlB7QKcHxsBBBnjWKWedRSjAjMOgAC/MfPHFLADeYL+CDHhNol5Ecij/FF/g"
        "7SQAACQAlgEeAPggOP0cVJXyNACF1VIrAHkAsDq73aupHCosaixywOwMAEYA1/+tJQBnUEOgkQzwlBgACxZABObmAuBFBsALC19kDOiPhS8ulB8WgDcYAIYA"
        "PxlwGegVaBWMHK5hAAQIAO40EjCQkAAJQNomcBYAKgZUy84AFQB16pnZQj5ZXLVe9CoY/CQ8FQEQAGcEDoJ7CSD3PwYAEzDXIPDCXB8A6VlhLzgf7BMD4EXf"
        "OAJSGV7kAHB7PcoA6BENHploMhLcyQGQIgAIgAAcWT5cAVYMvAcUAqCkoFK12BCI439WCJrzBezBt0bH1TRjoNRVMLYCCEQAHQLOyDwHcsop6QDMlAC8wH+/"
        "IFa0XNzKi9D78E/hfv7z3OC3sZUb8YY2SACtAxyCYSPTzQIwjJIAA0D59BaQvAkiBACPAQkBwFwEW49PBanpYr4V6N8Fx7YAUQvYPAkra4AwAPExcOx+AABV"
        "CPI8kLtfGANAxHbrQuHeoM3Ef5VUvKD+I/YBAEAIBGLBayIEvJZOgADgTgPAQC8GMACiFQD5JHwwBPAYEFn/ddD6ZwBUa9TUAlBN1ABZLeCz5XMgLAJ0ogRA"
        "AnAGvgss2gLi7o8qAE8DmNPmKoe+OHehWeARz9MAuDhgAFIYGBbeNiDDQK9hw3UQSAMgowLwAeC3vhYV2xiQ0gLSVqe+uWuGt4Gy/G+fhG5IRgCbA+ToAJwF"
        "AaAVYMEC4NAX576Y7fc0AF7wAchkAG4eRXaSDQK9RCpoCIgCkFAByHsAMABgzNSJAbEKQN0EWFhkXh+qWi++BwCfhCcjQOswAL8vEwAzDAALoENz+D8BgOXL"
        "31juMfBGkIFhr9E2km4fuQAMdLNAAAB5EJh8EE4DwP1ejAeNYQwIt4BsDCjQALCtwJocgOgYuHkPkEWANpEcQDwIGGgBoT0gNwQoAiZ5EqAZmPlCLlswc0E2"
        "AMx8ABwhMHlhCIBA6Sj3DoZJAhIAyK4AMADF4LpPGQMqR/3vPAgtskAZAQpryk3g+AyQeQ/sND8CQADOyALAEQBHARwAAAF5AZiz4AX+KwsAnwEvFggGXn9t"
        "GF0hBHsH4vDpMEuABKBTJ02AASClA2AugiEBKJaH+7IqAPQcVDX98gDLAWs6HQAyAYxGAB0CTs1XAchO4KUEAFgCGAILIgBwQthPCFLEz/JfcxZYUyAsoAGg"
        "GfCEIBkABYE8fewA0L9TCQmAexNM8D0wGgARERpVSU0AOADH1VcXzokcsKYLQO3azjGAaASQG4ISgMQEQAuAAaBNRAG4zaRdrxzs2xzie5KEBYIYBEACAwKA"
        "UI1IAjDSAAAlAABQIVgBHhN6EVYCIF3uAMBiQPVYBXCS+x6sAqBxo6o1nSlgcBVMLScANCQjQGu1HewmgKdmJIB5AJhj169Z8DGbE/k3/p97ABAIqJzgDQmA"
        "UyNQKAA+ZOtYISDyQBUDxGkxC0CFCqExcOo9yKo+AK21AhRS/icFgANgkgC2FVgzsQKIRgAKgN/nByBIwAy1fFNtTsa/MwDeZL9cFVgehGDY65S9hjJFoBAC"
        "ABsDEACdHADiQyBQABgAt+jyrxgbjwHV4xXASdb/PAuUZwsLnZsg6DFw/RpQIAIYAJyrYIJ7AKekAjDTArBgQbr70wBgtnx5ihBwDIZ5aUHAJAxq88jLAiQA"
        "JRoAYg/g2MiT8FUrIABa26c/+HsPPAbQ6/8k/z3Q6o1UClDNHQIBx8Dw+ucPAZERwCSB8SkASgA8ACYFAJiTE4Dp2QCsEASkMsAACBQJcQCGOwB0ggCktoAB"
        "AOrRn9ZF8tkffec3+3thnaw9IAgAywJVDtggPAZ+jgMAjgBt2nhVAI4Ap0YLQAPApZdCACZLAOY4BMxZkM8mZwKwYsWbAgFKB97wQRhB5IgBFkQM6CVbQ64E"
        "6GPjxSceVYEKAJEXodlFAFYBmMPBm3/y3n8WAxL8r8+BHyezwEbVMkrAUAQQy7Z1mwAAaQmAAsAowCQAgEPA5Hz+fz4FAG6KAI8BrzQYQSeJ8jdBQC/VEdCF"
        "wEBAgADgyArlw8cAAu+BMQD66BCAXn3kEsBiQJ3oHiDyv8oCeQ4YOAaI9gDka1CnFRoAVP+ujckB2gAAgqcAPP9jBZhkCZihCXh+wfNlAoD9d+o/jQKgEXjz"
        "TRIAS8GIN9JMh4Fhuj2sgoAHwFEVwxVA6EVgAwD3N3r4k78A1rhOtYw9IAyAKAICMyBwCsxmAI3w+lcIiKHgKACnJADQxgWAe3/O889zBEgAntefuKs9UwAA"
        "W4BwsADoULA8pAMyHKQC8IbpG6iGAAVAJwNAxbQWoAagolaATkXe06+tWzeqWsf1/8mu/zUANUUvkO0EmRywVmAM3D4JbyNAGwhAaxcAKgH8vV8AxACYo4w5"
        "biZ3nifpwqWk6zUAtGkMIABCBlaEhUAgMCJYIFBxwQNgGASgkw9Alv/VJRAagE4YgE7q7d8qdfhdoFEAzG3Qx9Ur5ABUqV0j8BoATAAa4gjQBpsbAjKHAAIA"
        "TJIATJ4BEJgp3cZXNHB9tk2O/SP733AAUEKwIsyA3jxanqYCFoCRMQCyxoCd1wAkAK1bqyd/3dffG9etltUCNveAnHD8cYUiB6wdmAKFQ2DyPTATARz/X4oB"
        "+P2p2VtA2vsKgMsUADILnIw0YI6V9ETfc5szeU78BwgAOALhjGBEPEeUttwSMOw1TICOAQgA7P6wAFRBABT7ACgEeAyIdQDgi7CiFcRywNroJpBgD7ghiACu"
        "ADgAJFcAZ515JgHApAAAuaxsAOC8MBMABwMkDwCA4X4ZwOzffAA8/5MA8JIvAACLAXU9ATiJEAB+EFxkgYU1jwP+ryH3AM5RAJyNMwATAdq4dmkYAK8CgF1g"
        "B4BJOgRMnvzMjGfmzEEI/B8FwAqB5SAIAA2EBuC1QAzoxBUguQUMQ4B6+N0FoJOIAfWdg6CBCMABYFkge4G8Ws3MKUAtADoCtGlDEqABSK0AuPxz4wAIAhgA"
        "WgE4ANN/dQBWrViRCMFyVh/kBWDEa29oAqwEYAAyWoDEg3BKAUIAtO7UqGrd0B7gye5t8CwLLLI5YGwPAEeAKADxKUA9BGD0XyvAZZdZBRAAPAMBmFM2AOYf"
        "IgAIguV87yCfAhgARlIx4N+OqlghVwWgAOgv/e8DICSg0AGAXv/qFAjrBdockLwJBPpfR4A2GQDkSACAAkAAJnkAzCFWtPw75eT57FcCAKsYAOwjEwNRGqxY"
        "LjeP3oxj8KbdThjx+htqj1BngYN7OQBUTNsErpIDABUDIABmD9C8B6XOgdWuUtDY5oC1qE2gc6z7dQRoEwUgugfo9IDPcgBoMwkmARgBD4A53hfW38z9EgD2"
        "b/PnzJ9PgsIBWMX9vyoRghFv+uZ2jiwcAoA3XtcaQMQAC8Ax2S1g7f9qHIBOAQAEAQVMArIrADEFXLtqQWHt44iD4Nj9GgAZAdpkAJCjBXhmNgAAAebQOcDV"
        "/Os5c5ir2ac5vs2fPnk6+/78+fLfOQba1P8AA2D1KmUcgMyEYMSbbnbo4wByRtk5xBJAA3BM1h4QuAw8DkAnGQMyCgCZALCDwCwLLDiOvgqwlpsAmgiQBwDX"
        "/acQ698A4CcBzzwzZ/p0CIBVeGXGt8D1/L9g/xkDAOKjCRB/PM/AmQ8BkEqQwcAIqmVkv0AJowHgDZwF9IIAHJ2zAkgDoHH9hARAngOreVz9ApUCZFYA8Qhg"
        "AEhPAIz/DQCXuUkAkwBhQAHwMp+O/pyO/oUBAIz/o/p3hQ0DYLWwVcg4BwkAUB0kkDbKsvENSMBwBcDAXhqARkcf4wGQkQBkAtBJxgDS/yeDCpCngPw+0Ab1"
        "jotcBQM6ABkRQBDgKUBWB8gDoI0LwDMYAK76at1jDqYTNhl43wIwXevBHKEAyP0ZMWBEVp6I+wZWAUYwk1vC4oJ6qwDHpEwB4tcgEgAorFo/2gPW78EIzx8X"
        "OAhup4B1AIhGAFoBUhIACMBlFgCTBjxjnDhZoDA92SZn/Hu5ASOWj8hjvUaMKMPPK69rA+naiQKAHBWgAOCYgk5FrSPG3u+UMeDk4CaA/yAozgBr+QUg9///"
        "vjTLMADRPcAzz3IAkHaZtEnYJgtTfyTbZRn/zhWASYAXBYLp4IgVifbmm3D3UCoAIQFCAeiD4NSL8AqADAUQMaBa/dAeIAVALeo2cB+AeARQIeDU1D3AM10F"
        "uNRxvVAAGAcyVzSy56Y/N4l9RBVg+eq3Vzu2yrOyACBNdg5lS5ATILuBvXgOIAnwAcgMAEIB4gB0UnVALAEU78HYJ4Gk3+FFEGfbEpBvAjY8TUeANm0iBEQA"
        "COs/CgGX+RHgGSjpc/IwkBkClq+mLExAmQF4zQPAKED0HCDuAacDUMRjQKwDwDOA40NTQOe4AIj34HkEaB3zvwQgfwJw5h8gAIiAZzABuRSAacBkpQD2kwPA"
        "itVvv/12CgOKhDIBIKOADQIgBLAq4JjkFlDVAAC9Ol111VUuAQX8FeCw/otzAMdHb4LCFcDZOgJE/c8AOCVxCjCoABQAz0x/7rkYAM/ZP5Svn2PGAJgq/sPn"
        "9N99BXhb2GraVq32AciuFHwAlps0YLhDwL8dfUyOFmAAgKtEVnEVpKB1/8IMACJPwteiE4DTRARo0yY5BJySKgAhBQAEPPeMIGAy7XnpX9+mTprqfc9SwL4o"
        "t/JtZauDEKyCGIzIzhNx0rh8RUACevWXCnBsvgpAAHAsBIB5nnvfAYDHALAHoCPA8eA9qOA5wFr+HqD0//++tE3rTABOie0BnGILgLNyAyCTOrDSxdoO29Tn"
        "pk5hH6F/FgpgAIgJgYkIqwEAKW0jAwAnYIQBAFSDCoD0BFABMNAAwJzf6yq5/jEBMAaYBpAGoEbwGIB7Dsj4/7TMCOACEBkCcAIABuAyPwsUDDCbFF7x3NVT"
        "mbenyk/iT64A4q8hCBwAogyIiDBiVYatwEgcPgCqhgDgAeAqHQMMAa17oRjgtoCPz7wOHkwBagC8CNC2Lf9NA3BKegXwBw0AlQRYArgjJxOunyo/hMu1TVN/"
        "TpmKTaEwNQxALBwIAPzEwLPVtnIQSaOKAU4IEDGgUflj81UADgCdOkn3c98jAkwMoPcAiedgakc2gckI0Fae4wpUAaekVwB/+ENAAWTbxwAw1cR0tdqnZtok"
        "QcM0kgIFwDvsF4UADYEEYLX8HfL/als7agAoCeivFSBPBeACcNVVSgKucqIAigHxBDBwFyD2v4wAeP23dQmwChD3PyaAWwSAyQYAvqKF/+WiFwt9Gl7y+C/T"
        "pnDniw/2eZr4pP4q+eEAvMN/kzrAGHAxGJFQK3gArHABGIYU4Nh8GYALwFVX2RQAEIBigAtAjZS7AFEHwI8AbQ8BgDNdAHAIuCwGwNTn6KU/DXw1TdsU/QVB"
        "yDQBwDvC3iYR0MEAULB8daKhvgEtARyAf7MAxKYAnffgGAA6AlwligCTAsA0wMQAbw8wcg6U3AOUD8LjCNC2LUGAAeCUU8JNYCcF/IOvAIaAKZOnAAAYAlOe"
        "caR/muNxx8YT39M/PFUC8O47xt4OKcHbuQHQiYBqHKnxIFIBclWAwv/VSQAsAjYG1PPGgP3LgIMVQEMYALwI0JYg4NIQAFkCoAC49LJAFiAYmMZ+T5kGPB/2"
        "exQArQj8swTg3QwEQEBIVgApAgQAAgFTBhAAxFpADgC9dBOI0gAeA+r5AcC5DDh8FyDoAHE7/VQUAdpmAxDaAzwzAQBJwJRJU6ZwCXj2WQEAc/n4aTKpm5Zo"
        "4zP+XQEAIWDODlLw9uoVq+OVohMETOs4E4DwMRD/SWCrAFdhAJw8UMUAXAHUCGYA7l2ACIDTeQSg3W8JoBTgrPj6V/4/kwZAGAeAS8C0ac9wAGL+fPZZ9iG+"
        "UF+Pf1b+XX2mAWC/3kWBgAFA54USgKzeof4H0TlcASTABaCXBSBHAGAKUEkBwFx9VYwAHgNOyGgBh+4CtAmgAABHgDgAiUNAxvuUAowHBEyZ/Cxj4FkJAOF1"
        "7uxn+Ydv49HfLAbPAgCUvSN/Yw5cMVi9cnW0byBzRkuGaBy5EmAB6MUAqJSnA+ADgCZNcBAQMcDxv18BOHsAdAXAFOC3IAK0PRQAiPVPADBq/BTj/ynPKgCQ"
        "pD9r/nw2bOP9b1lJeBYAoP8QoeBdEw08IVj5doqFAPAI8ADISgA0AL1oAJw0oEi9BWr9jy4DrmHOARJ7gGfrPUDp/9MaXFo2AOA5oDMDCQABwGWTpow3AHAE"
        "ntWSnuL3GAAaA07CszIEWADexTnhOyAxyAOAQUC1jlUMWB4AoFJ6B6AaVADu56tiEtCpwEgA8H/gIoDgHgB3P4oAbQMAXEoCEN0DcACAScB4CMAU41AV6xNt"
        "fMa/l1v5bsg8BkSNkArA26ZzqAFYgQAYlgFAlQwAemUB0AbGALgFlPkcFFEBODVAmQE4K+R+AoDxAQCefTaH/xMAeCeZAAXAO7EqwUVglTx3YIKASQNpBQB3"
        "AQb1PwOAXpAAHQOCANROWf86AoT9rwC4jHuwIH0KJAuAKQEAklw/RfwePyVTAd6nfP+uqgxcDDgAql2QTQFPCUfYnSGqDhAA5AwAAoDBqgscB8DGAKoCqJEw"
        "Bar8f3ogAkzKAOCstBKAAGDUeEyAcGf2iuY/Zz6mPDuFATAlG4D3CQDA1z4ATmgAXSSeLrwLGBgBpgr5ORECgOQKoBoAYFgAAExA66t0DAjuAdSmM0APgEAE"
        "QARc5oWAtAqABMAjgAZgilzqU4zLn9Vf8z+nPK3pMSBM8QDgRuqARwUJgJ8vvvOukYfVK+FYqQHAxoB/q5DcAaAB6OUZSAPatJExwEwBh4cAInsAHIB4BAAA"
        "IAWI7gFGARjlSYCEAAOgvDwFrXvBhPyXZxkA+ocUKw4B5Va+bywkASAnePedlVSN4Jj4UQPAaigBXhLQqELuAFCtWh0BwFUUAHBjUDjFvAd6fOgyYPIuQMf/"
        "8RoAJoEMgOQhgBgAo6QEuAiImG78a5w7JWATRwX+4Vn1CwLwPhUMXA1QZWMUAwnAOxiAVUgCTAyIA0D7XykADcBVCABZB9gXoUOvQWSsfxYB2l5K+h+GgMuk"
        "ApwZvAsQ67+YAwk3gmgARsllDJwft1HBf5H/AxiAYDRQrQIDAO4XkQAoEViJzhb4McACkOF/CIBWgF5+JxANBnCv8BhwvHwOKN4DxncBogQgFAEmuQBcJgBI"
        "2gP4A6kAl2UpwKgpyTaR/eI/P3Gi+YZvBABRKbAKIEoEL0eQgeJd20teafeFHAlwAKicvQeUFgIcAq7Sz8EdH24B1ApMATYU7kcRAHqf3+akRcAH4JTkAiCk"
        "AJKA8ekAMJdPFB8TJ06QnyaMYh8Tlev5P7kUBAAIpoXvBPsGZlcRFpAcgLf1gNAqLAEagMqhPcCQ+xUAysehDNAAUCgAqJE1BUROgan1DyIA0v5JVgQAAHk7"
        "AGEAnlYATJgQBmCi+jQRG/O7sFETjEkqJky0FEyMASBl4P33UwHwcJAErBQdoVW2IezEgLIAUD0CQK+riBigKwD/QcDQXYBqD+B06X8QAXACYAmQ/kchAF8F"
        "cmY0BYwpACJglKPx1tW0jcJ/nWhIUOjEABAywAF4PxcAZmvhHQ2AImAlagWMQABUzpwCg+9B1q1MADBrFv/tIKBjQM3gg4CBm0D0HoAUAC8CTNI3+spb/WgA"
        "8ggArQBPSw2YYACYMEr7fsKUuOdpAKAeCA7KrXk/y95VHyIolEkBGAHM/StXrsoGoEqVTP8jAHpBALgRABRWrR2ZAiTvAkQJIB0BrJEAnOWeAyoLACoGCAS4"
        "9zkAAoUk38cBEHIgANj8/ubN76eYIGHlO++/m2pcAtTmERcAtw4AACR3ABwAwDzgLG2IAFGduw+C1Yq+B0MA0MAvAfV1nhoCD4C0PcAsAAAB3KbIpC7T//zn"
        "xX8yftT4+E+WW7NZ2ftJFLy78l0JQjIAshpkQYBJgAgCIxABjSpWTt0DtA9C+gDMmkUDIGMAfw8IvwcSvwtQVwCyBOARwAkAjvulBAQB8JZ/ugIYAuCKTl7+"
        "4wUA49MASGRAtY51qUij8L4lQAHAOkIrV4UAyPB/Ne9FcAuACgGzoFExIKMF4NwFqNzvRYAwAEwCLoMA5EwA8gEwhfI0X/OEcQDGRyDID0C4aFTZAqBCNI4k"
        "ACIH4AQsxwQEAIgFAAnAVQCAWY7hIHDVpfBBoFreHkBoCMyrAYj4D2OAAeCss5xzAAn+pxpBAgBAwPhATBcOHk/6f/wo8PUEyZH95AKgKNhcBgBoJCQAAoHV"
        "K6W5WQADIF8FoAAYqSqAqwj/z3JKQR4D6Pfgap0TmQJU7icjAAHAZRCAsw4PAJCA8RCA8cjftO/Hj396/NM2j4Q/PkH+Zr98ABQGITVIBkAmCu/ok0d8V0Bn"
        "AYYADEBiAiABGGEBmDUrSoCIATVDDwLWiu8BUBFgEmmJAPwhPwAWgfEmqVN+JHzOnC4++JfM5P/CeBcDhZAA4MPNAQbIkJAHgPctALwnqAnIBiDD/xqAXkEA"
        "MAE8BgQTAOouQOT/0xviCED7X4WAywgAUtzvHg0bFQZAZvhmjcuFrhzv2yj4F80BwEECIH+HtOAQFOB9BIAKAigLsABUydwDogGYNSuDABADYneBegWgJOAM"
        "HQFM/zegACEAUvTfPxtIAyCSuglQ4rNsFPE9yYsFQFiYABEPDAj5FMAC8I4BYOUKEoAqKT1g9R5g3cqFWQAgAngdEHgQMKMDICMAlQBMJkOAD8CZZQIAKwBg"
        "AMT0p1NsVOTfOAjl1nxojbGwOWICg5Vp/QICAFICKADiFQB/D0wCIFv/s1IAaC0fBKAFwLkLUHcAtDW4lE4AXQJIAM48My0DCAEwygIgBFwldU+n2lMxALgQ"
        "IAA0BzEI1rxPBYZI4wgeLfALAQZAlaxzQM76TwQAEyBjQC3yIKB7FyACQEcAz/2u/0MAJArAHxpREYDZU9hjoyQHie5nALCP2I+4AGzOigcKAJQjeDhshgC8"
        "70kADAIKgBwJQJ1EAGbhGNCAvgyY2gO0HQAOgIgA/vqfnKIA1B7gmYcAgJT0dAEAADyVBkCmDKzJCBLvOz0lnjO4acAKD4D0ClA8BSMA6JUOwFUiBiRdBozd"
        "f/rppza81AIwqS06tZ8XgJgAOABYAp5iFo3pTz1tXPwU/21M/FUAgL+VBkCIhCgARPkgkkYvEbQEuABkJwASgFmqBRgBACDAYsBvG5gpcGIK9Gw6AeQRoK19"
        "0rsturjFIcAH4Myz0v2PARg1Kg8AT0VsFHD+0xqAp6IAbI4rwPtp3gcA2GFBEwNsEtDomCp5/C8BqJ8GwAwcAxKGAE7zAYA1ALq9PSsHODPP+g8C8ISC4Gnl"
        "RB0SnkqzcaXj4j9QbuWafJbr51cSJtw+YAD7PWAAbwQhADITAA1AAW73Mgs0gttepSa26x9HDQFQU4DA/zwCtLkUDYROoh0v24DivYAzc+wBAgAu1s8FlDIz"
        "IEAx4FY6KttKxUepMfMfEf9xZghw88EcIWCz7RsQGgAUIHAOqGrI/1wB3lCbANEQ4MSA2mEAGtIAnPHbRm2d9T9ZVAApISDP+g+HgCeeGDVuHF/G454yMT1h"
        "/Y97ahz/z7gCRDWAAbDlwxy2WTeOPtz8YbSDpL5r+wZr6DSAAZA3AAgAlqsOUBwAQ0DbGTAGOC2ghkQP+DTQBcIlAHpwwyOADgF/yPQ/A4DIAJ944olx454w"
        "UfxpHQKeeio5BGT8gABgSzoEHIDNyO+GBJU58Lay/ecYAIKARscmAIDX/0knMQBWpAFg84DW9Ws1iB0EPo3KAE4949K2bgmI/D85AsCZhwUAwQBM6p6mFzz8"
        "i1z+wkr1FwEh4ABsYQBsya0A8bhhGFhju0ZOEJAEQADSEoAgALNnzyYAYCYJ0HWAdxlwMAPkEUCtf1MBOE/uBBXgzLNyBQAGQOllpX4KaAAYFwUAeNyxUvvl"
        "U+PGUQBsUZaoA2vyxAsMgEvASgeA1ACgAJiFAZitbdZslwAnBqApsIZuADj9dKcGCOu/QwBWgJz+ZwCUBgSAE2DcN8pb+OOiVup/C2kBA+Aj9stAsOVwAsAR"
        "WAN6Au+scTUgDQDX/yfVr1K4CgMwGxpGQGtAm/rRy4DxHqCqAc64FGcAxLNbNABeAnhmggJ4/h8FAFDLtzRh1WcAoDngIIwTAFgCBAVRJcgHwIe6ajAasMZp"
        "B1gAMvcAjf+5AiAAZntGADBDxoBzokMAp2MBaNT2Unr9P0MQIAGYRAOQEgJ0DAgAwJeuqOvHxZf9k0+y3/Jj3NjSseOeHDc2xMA4AYA2CMGWwwyA0YA1a2AQ"
        "WGkBSA8AUgHgIp+dQEDbWSIGkA8CnobOgcEIMONSWPpT/p9MKED6HqCTA4gwQEYAu6J953P/Psl/s19jnwQ29kkGgPwW/wH489oMADwSfCQ/tsTSgkMDgNUC"
        "mIDlGoCq6QFAKkDc/xCBGZKAGW3qnx3YAziNFgBeA1xKrP9n9PXNRAwQCnBmfgFQACABeIIgoJRe89rf/DcwC4Ayj4Fym60CfCSzAU7BFpQVbCk7AB+akTMF"
        "APM/IkABULVqagnoATA7ZC4Bs0QMIDpA/h6giQAsB3R3AJ6xLzgQaWAIgOwcgC9/UgAQAqVoHY+FvheuphRgLPyOCAw8TIxVAHzk2hatBigx0CDkBgD0BBQB"
        "KA1odGzVHBWgBqBKCgCzEQAzruIxIHAQmHC/jAC8CMDuh0akgRyAsggArwI4AaUR/4/VAEjNh+sdO94NAeInJAhIDsaSABgGcG6oYkLOzqEBBmoAjAKJACD/"
        "IwWYPTuTgBnKWAygDgKT+n/6GTwCsEkvnP8/80yMAHG/Y0G+PQAEQKkB4AkEwNixyu88qRsr1r2/3lUMAB/sUyn+IfvfyK/G0gBABpzskDeOPpS1QjxbdEOG"
        "EQHhf7NR1KhyNdflyOl1jdUHVlUBMDsOwGxHAlgMsNaQtjPOYL+FndqIn/iaFPE/lQWIKgAUAn/4wx/yAKA3bJ54wgWAL3MBwLgnwZpHQf9J5H7x76XK1/Kf"
        "lf/HjjXxIAiApWDLRzIrEPmBAGCLrwyGBps+bqEA2KyjgCag0ZEVy1dgVlGZekGoEnV5nLGq5Qvf0b0/6el57Dcz/ikcBWYVHvvbHFahcKYGANR/yP0OAKMY"
        "AFMKjj7Tt0z/V/jfIgLoGIC8zwGwSd1YHNPH+gpglH7Mk2NKx4h/GKPixZNjHY0ot+6jjz/KsC1WCz7askamiVtSDCeNm6EGmN3iwrLZpavU2tcAAJs9L0RA"
        "28LCAvGfFyTZpXzYF/r/mcnPRGIAu917PCMg8X/ctUIrAKWuAow1C1gAANa9yvylw8eMYR7nv4GVym8wFgwqFhL2iwMgLAsCHQ3W2OxAIhGjQeQMznCRQwDL"
        "EPUVdXxsdNVy4sFq71myt99dNct0/Rz3CxkIhYHZs2fMld+YOXPmjLDNFDZDbQFMDgUADYAmYDyPAVOeMVe6jR9/Wcz4Ur9MLfinn7A5APt4YgzwPgfgCQPA"
        "k2Phuh87xnX5GBcAxwAEAoCPlX30cbYWSAA+2hJJGrB95FQNGgFnYmSEtav0kSHP8CaPbfs67hdBACKg/gPlb/zUT1vq9U90CYQG4BnK/UACpggAHIdfqodE"
        "KJP+vrjUMe5/vPptBGBWamO9v9xTAHjSUsD/RywASgc+TgDAcXxUN5yqIUAAt1nLmZtG9AIwzBoR2uSFff95tDkaMFMt+bYyFsxoGzdwBUxo8TsATBEA8BVN"
        "rnbS+xQAHAHrepUBPKnVngMg1DvB9wEFMCAIBBwAMiHYsnnLR3lsyxq8wbQ5QsBK7qgR8jd3ftj92QAQGiAJaKtVvm0WAuTjnSEChORPigCgMChlolB6KfA2"
        "BUDpEzYCyAAAkkCe2jHfjx0z5tAAUBQQAOiAQFtuAGw+iBGgBweV10eoj4z1z7w8KyQAUALmWgLa2kCf5P5Jk2cA/08PACBjPtcAGdMjDJRm2ajSMdz/Y8ai"
        "/F+F/bEsq0/1fQIAY4IABDnY/NEhAvDhZheBla4KxAymd9zRIQBwEGAEzJUEtMXZHi3/8PgPc+8M1//TSf8LCcgEQBEQIYH7fwxf408wVwsBYH+M5cuVfS7N"
        "4/3RY0aXso9DAEAxoIqEj3kIyAcAB0b3kpLiwKwYBK734wBYAuZymzV3Lp36B/yvh76ecfzPHm8PKADP+9kl31kEXFYa1QHufSEBEgOY5kcBGE1aKfg6AMDW"
        "j1OMFwkcg3VlAmBLMgGz5B+zM9xvIr8GYOnSqAZYAOjqz/jezP5yv7J/mCTWv2XAcb8iwF7mzR76GJUoAiEAhI+5359Q/rcRHwEwWq9yZY87vn+c/yp1vgv+"
        "SwXAVmUfp3GwTnDwcXbFqJoLm3WhQKQCIBFY4wDAEJgNK/3ZpPdV74+7X/h/aZQAbjNliU8QANMDsapncP/PmMTdP0Ov++kGgOcgAVMQAE/HCBBjH6URBKTj"
        "x6g/xrrZXmnGmn9cfjz+uAXg8cc9OiwCFoBEBj78yCkZpLNpAD6GOYM7bOQisAYDgCkwrve7PkuV/5dKi0UBA0C0C4RsElv907nn5W/h/+nPuRqAABhvNvTK"
        "EAGwxo+NJHXY78qU6+UH//3I454yWAZGOwBwBrZmKUAkSFDf3GzySD15BgmAbUGJwCz3JNHs2RwD8UFn+0uxOcHA1QANQCoCk2bMmC7X/3RpDIfpz013dgQw"
        "AE/bsV6iKoxmgJlJXilyvXD046Mdx9uPCACCgdGjGQDffrv1WweCiBis+ziXffThR6ixAGuCzZ4GMARmrQwa4f6lPgCuCrgAzBWpQDgb8AAQnp8zHRn0/7Nu"
        "DsBObyMCRvEHYBIVIDOvLx3tuB9IvveRAcBoBYDwP2ZAh4SthwqA/nnTNdziIoA1YM3skPdd/ytfz166NIOAxfMgATNkJEjWgEnPzGHenzMHEfDcM1NtFGDP"
        "uuIcAEmACgWjLgMUBFOAMTkAsI4VEhCyRx5TseFxIlNk3xUKwI0LwVZCCrYeJgA+didPAwispE6VznMVYKlZ9zQAS6lEAAAwNy0OzJkzYxJ3vjAIwHPc/1NV"
        "BBAvuGAAnn46+wQnuf6FBvCPx52CXsf9UiP4MbcbK30E/k3mhTBzGG0A4DpgOPC1YOshAmD3G2kC3ndPH69c4yKAl/7atWtjACxdAiRg8WLu/4ULAQCGgAgD"
        "c/jKn6S87/sfSABQgFHq/qaEE7yU/wPNOx6uxWcp6UrgsT2m/3zMfjz+GFOAx/DPidAAFOBb1wQRW0k7JAA0BFu24JoQ9wRWemfRGQpr165cO4/9En5nnl+r"
        "/1y7dN7SkC1ZokMAZ2D27EWLOAEz5871EJAQzHTdL2wSuf6fM+uf+x++3XSZucAr4Qi3o/9y+cP1Pxok/OJPAYDj/scIFtgvbhYAxIFmgARgK4gIBAKsccRz"
        "g61lA+Bjs4HoEqAR8O4fWBu1KAAMgSWLhc1bvIgZ1wALACJAJIUzVZHIHR4DQCAwldk0BYBFwChAAgGi729dLzPA0tLHgf9H20bPmNEmqydNuFy6HdpDjykS"
        "Hn/sMQKV0YQCeCwgW+clCeqLjz8GoUL9y8cCGC+VtLEAI7DmfReAtWvjAIiqb+naD7jDX3nllaWveAQsVggIAhYtggC4BCibg2yy636pAVOlTZumCLBv+sA7"
        "/DIVYJSz8lEZwBV/jE3cbF3vrfvHwvaQ+w0nHEQBwDQQAGSbUAxZT0AMPBFQgQAAIByc5X6uAB988MHapR+8wo3QAO1/RQACIMjATAzAdMyAXv/c//oh79wA"
        "jBo1ZhRr+OPKTy5/tf6Zo8c8DvJ1ldVTCz8PAFoQFEPl1n+7J8X7Ok3MC4D+eVcHrAhs+nATkIEk3Yc2j318wO1VQYD8jQhYAjXABWBuyP0zkQJw/8+BBBgA"
        "nkUETFD385ub/CjP22mfMXr1K/ePseGfS77s5aiCXsZ9ntU/luj7CABGCR4TADAE9qTqgK0acgFgGgtb/TCwiZk9Ts4eMVqzVlKQAsK8DyQArwp7xRECD4CF"
        "LgBz5y5YkKUA2P/PScMK8Kx51Gn8FKgBT8lLXggC1I5fqVn8fPXr5Q96fMb3pq5/LC76iQDIjEEogDQJQjoAhgP++9utKG0Q35WasW6r/NrbcTAErFu3SZog"
        "gJ0lfH9tHgX4QAnAq1wEXAKQBEgAFspy0Lg/EQCcBk4V/n9mmiFgigUAXeQ76im12MHKxxIAW/yPa/k3/V2o/mLNP/JY2srn9uijjz36EPvgX4Ss3Po91r4t"
        "AwCBeLGVVAzFAUZgnSaAS4E6TJrke+56FgI+MGZVQHh/mQFgCQZgIVaAubE8cDLVB5gqFGDaND8HmKBDwHhzmxsY8MTT3mK7D6QAPObzXzz5G237NjjkPxJ0"
        "Nm0P6S/Yj2QCsEfEgj2HCkCGYhgGVHdwyzorAps2rWEfG4Vl+p9nf0wBrP8/UABIBlz/SwJcBZBBAIvA87EqQBeB06D/YwBYApzjPoGRLVCsj3b6PWztP5Tu"
        "ewyABcEFYO8e38IUrPv20ABAIqB3CDZZAtbIPzZqW0uDsGGDQmCeKwCGgGUmBLxsFYABsMhB4IUFyiwAzLwcAAMwTa9/Lwcw1/k/TSCAzvvQAIy2G7vQ/Vr5"
        "IQCPxn3P7ZGH/O85AOz6addPJAR0VpATAPLnAQG6QbxpHQYAICC0QGGwQTpf2NoNDgCGAJkJLFu2TAPwspUACQBCYAEm4HlpEABfAKZNCwMAJYB7f9wTpI1x"
        "Q4DJ/UG/zqv2Hoqt+0e8vz/ywCPedzkDjz6mEgMOwE+79ggKAoYpOBwAaAJ2GBHY9NEmFwCEgNWDjRs3bOTOZ/aBCwCuBZZxc/2/aO4iCQAg4IUXHAQgA5Pn"
        "PC8SAFwETJ2mYsCz2P8TJ8h3+rAAUASIwz4IgMfHgITPDf1OVv8osfgfkR53TAGgMXjEkYJHGQD7FAF7BAO7AkqgKVhfNgB+9BHYAQmgACAR4ARI+0B8cgD4"
        "AEuAJAD2guYu9ACABHAInocaMHnOfFwCmBpwqgfARBUCJuAkYBxXgXHjnAAg/W8BGD3mcbOx6+Z+sKx71PH+I4+SjrcAWKNEgwPA7CdGwU97OAkUARCG9ckt"
        "AwzAjw4DDABuDAJMwNpNjkUQkABs8IOAlQCUBC6GCgAZgP5f8PwCDQD/NRnvBegewLRpMQWwMUDf3PgEcdjTzQFGZ7ufA4BWfdjzBACGgkccAAQD+3gY2LVL"
        "fOzKACAHAxqYH3/8cQ/7vcdDYAdDYMf27ZoAD4BNUQA2LNWxANUB2P9OCDAEsKUv1v8LWAKefx6FAJwEcvebJpDXCBZVwAQvCRT3e+ij3kr+FQKlZt/HuD/o"
        "f5zVZ/qeBsBRg3Lr9+3ft3//PvGh7Sdju37au3fPXpgjrg+zEQJG249Ou2HHDoXAjh0fbRf22WcEAJs++WTjJ2Qs2KYA2LDBUiAAeNVEgGUoC1QALAIK8MIL"
        "LgBaAeY8LxXg+fmwC2C2Aqe5CjBxCnuP3S0DVQzQ9/oIAMxhrzEIANv6BdXfY27S/5BZ+wn28CMPP8A+AgiIvIArwC7SIgog2wVp3cNI0qhiwMc7tmsjAdhI"
        "+d8owDzgfev8V0Af8GW0HaSrAG4vGLO+N+t/jsoB8B6A3gac6lUA6kXnUe7q1853DnvbIU+56ktB6se+Ln0MN/tBVk/4OWQPPfzQA+xD//WRh/z/tty69fns"
        "8Pz8OtJ4mp+x/7fWHf2aPW9p+GCQnAFBNiO4/8eGQJizvYtA3XtB+V0A5vg/eMIt7/gXdTgUueYhwh544OIH8lnWzzMF2M/Ufz9PBHYFDOWF62Wa6Hw3mjO4"
        "31L25bc7gCkNYArwGTOoAJ8yo6LAhm1GAaz8vwI3A4hGoK0CmL34wtwXvBAAckARAqZTG8G4C6i3AnkLYBR60PEpqwGyHQDSvzFmC/DxMTDslyL1Nxk/EdPR"
        "Ug/YA+Iz++eHtRLw/+wRExfKrT/wCzP26cB+x/apz/tAcrBvlygbje0BX++FX0tjycN6BgqA6aef9+5i38VhAFKw8TMeCYRt+gwgwBjgH9x0BsB+b1M5gF8D"
        "giqQpQAvLxaB4KWXWA7wEkgCXmRGMCBs/vz57EOUgdNRETDNaQPrKMBTAC8H4Jd72xwAHvZWAIyGp7tGh3I/A8EDSdpPhwBj1v8CgAP8tzQMgHH8LvuVyBlY"
        "cmgAEAwwQfhJaALrJeyyHt/zEwPgpz1YTRgASgG+ZOYBoJIBy8CnxpT/jRZscwBwWgBeFSABAFkgEwHl/wUvEFUAlwEOwBxXARz/mxJAAwBedAIaMA5d4mnG"
        "vEUCaM7yuP5/1Mn6H9DZ3SPAzXkBUEoAFIBJAKDA5QCIgABgn2s/KVXgX5kigheUDAC18p2IslcQ4CCwnRGwzuSD1jAAQAQ2KgA8AcAAmCDwEq4CuP9fdNe/"
        "CQHzJQDTn9cAPCcnQQJNQF4FGABwCNAAwCv77Jz/GHiiz1n9tuWji74HHg4sfa7xnsUAkFKgAVB20KqBFw44B/sZAPv3EYagkO7mBHBgdu2S+cVPQjckA3t3"
        "7d2rMoEvsQRs9AAwQQAgoGLANgTAq24J6Pp/8SKhAC9ZAsIAzBf+ny9HwuD6d1tAmgAWACa6CvDU01gAnjSXteGDHs7699Uf1PUPU+7PzAF4EkCC4ADwi04I"
        "jBYAPeAUSAB030CxsJ8Cgjtdhwz55T75lTC28k0yiAhYt92XgE/dKGDSgG0gCXzVCwEmAQCFIA4BLy4kUoAFz89X/hchYA6eBJvmZoDPGvmfYHMA52k3A4C6"
        "mwud9HkcH+/xvf+oU9dDz2fYg/cjQcgA4J+//POf/9QUHDh44IANCpqCXaJqgLqge0j6r/wvWiV2aWCEeLD/kn3DACDMJcACQAYBJw2UALibwUgAsP/dHOBF"
        "QgJQEsBCAG4COxngFFEDTIQAONMAoBFkbuiEVYAZ/3AbP37DhzsMSjrytPx4EH3vwYcevPhB/D1XByQA/5TO539yBuQXUgtAbiAUYf1+r1wImwoZ9u/7djsA"
        "CPviC0vAuu2fGwK2h/IA7f5tsgwMC8DLYC+QZwBaARa5SSCMATYDmD9/+mS3BsS7wMz7AgDp/fETxo/CL7vjFECtf54CaghKHzfJPx7r91c/B8DG9NCSd+xi"
        "9qEBoZSAAWDcLSH4RUFgvy0wOCDSxF8kAAfkx4EsGPZhxWACYAD4CrifAaAR+Hzdjs8/twxsdwiwEWCb9P8Gthm0gRaAJXgvWPp/0UyQApI5wALrfwQAXQHo"
        "+D/RAICedoYBYJy9rNWe+x/9iC/9jz1qkj/Y1H0EZPW06z3vM7tPf4EReEgnjkoBkMlQoL7+xQFhPVQEZCQCEIDdu/fv5gTs5AR8hRTgCy0CnzMF8N3vZwDb"
        "Nkr/b9C7gYEMAALwEs//ZsIiYGGoCzBfEDAfAIAywGedbWDVBh6PAHAyAHV7Ny8EwBUP8gYPb8rby/1k5FcAANWnl72jANAcCh6SCqBCwD9lEvBP3375p/qp"
        "A7ZxpFIFmzCCL4RMMJ8fYACIP006uXv3rp07+W+gAYqALwQAn39uCaAzgE+U/5UCfBBoAqgMACnAS0gBbAbgZICmEzRHA/BcIAOU9Z8JAOPB487Y/+PGPunG"
        "f3TU6zFC/R9F6q8BwN5/MOb9B3wAIAS8NCi3/iAQAMr32AQAJlNUwnBQE+HLwu71u/HfdysJYBDgKCAZEArwOb3+UQmg/P8BUoBXHAF4GeSAL720yNkMIruA"
        "C0ANOH+6AsAMgjpTIM/a+n+CGgUbRfr/yXH6bl57wafM/hQAhP91+EctHwnAg9krXwHA9gI4BiQD4pNSAJMAZiFwcP1BEBoECAeZyc8HVeVwMArA7p3Kvvrq"
        "K4cApQBYAKhO4DYNgFYAugRANYAGgMgAsADoGnA+7wECBfBbwDwDBP63CvAU5f+x/vofrY56+YOej7irX+V9D6TofjYAMilgv5gCJKx7HwAYHpj9Q4sCR+GA"
        "+BA9pV92r/+OYSF+CzK++2737u+N/79yFQABEFaAbduAAtAC4AEgMoCXAADBElD7X7SAJisBmAoigJMATLT+NyEA+X/sOHNBuzP+qQAA53rd1o9b8z8gs7mA"
        "4EPXZwEgdUAAYHoAZQLASyAP/vIPpglCEn75bv13v/C/CDY4BRwAQcBXVgG+gABs/zyeATIAbAagAaBTwJeXoPXPgsBLC2cujEYAnQDOl+t/ugoBaAZkmr8F"
        "pP3vAWDKP2L9SwAeC3f+1NYdrPpEXU8udfmZ3A524EB2qArwj2DCyLk6KHKGg9a4/7UC7PQUYAcCIJwCggggAXiVTgFBDqgygEUIgBfoGnC+A4CdA5xGZAA6"
        "AKhJ4FF+B+jJcfo9D/eKN6kAkezP6fg9SADwAOl3Y/eZr2gIDkMICBUNfMWzsvG7g1oODsoIsHvnbhMCvnL9n6AAG4MKQNUAL8MaEAIQ3AhWEUDtAk5+LjQI"
        "/iwKAAgAmP3zN9pUAUj4/7FHSp3er03+zPIH7T4nq+erO9dAiPpvfiUAdHnA/idlANAhwBgHwMsBvzAEfMEVIEEAjP+RArgbwS8vse6PAbCA7AGoTSADgOkB"
        "kC0AswHAXvfG6x+86eMAwPN/dNaPjP2q7SPavOzXfVbOH3iwjBNBMCIcZgVQPUQR80WBwEKAEwF2yhSAyAFpBQhEADsWntYEckMAlQKq8D/fBgADwNRp8Qhg"
        "9gDB8+4qADypKkDY/zHHPksfCbT+3X6/Vv6LbcYX8vn9D9yv7YH7L2YfFAIPKg7KAgD586qZ/M+D/5A530GYBFIpwFduDsj8/4W/G/hpKAKoQRASAN4FhtsA"
        "UgBecgDwI8B8tQ84304CCwCmEgcBnoUtgPHmLJAFAPV/wPIfAy/9MArwqLP+EQEg7xdZ/QPU8gd+B3axwOABgoLDqgD6f+IfZrDgoPz9ncgBdJPgO1MDAAB0"
        "BBACEAbgU8L/SAG8DABGAOV/DcCLwV0A3QXUWwCT9RhI0voHANhnfcciAPCVL+aoF8r+nfXP6zW98DkAjvO5e4N2MfiaYqBcUlJn/cwBOOgvftEY+od2/MFf"
        "TNoHAOAMIAHwmgAMgM/XZQnAtm1YAdAg0CtgGwh1AXUEAAAEZwGFAKgI8NxkWAFOcytANwNgN4I8hf2vn/hyr3iW69+c9cPrH2V/ovA3Uf8+5P37QwufBEBB"
        "AEB48IFDVgDdQPiHifu//AJEHwEg/K+6AF4E+EL435kI+jQjBRQAeKNgfhdYp4AGAFoAVBeQfegxUA2ApwDwLABQAA2Afdd7LIr/Y8Dw52MaAKf541Z+tt8v"
        "GjvQ/9l2sfedB1BWkE8B/uEogN5C/qeJ+3btWwAOmBCwG0WALyMABAOA3Qg2ALgC4PcA0gBQHSC9DWQAmBo6CjjBywBcAMZGCgADgDjs+Qhd++OqXyhAgu5H"
        "AVAQAAB+Sd4K+gUmgaZ5SK99XwF4G/B7rwaw/v/CVwBiFEhEgA1AAV4lAUD7gDoEQADcCPD8gvmyAODuNynAc5PJHvCz+iSY1n+zBzyKmgKl1r9qAD30qNf9"
        "Q9EfFf2gsXN/mt13cfCfDk0BflGDAv/QYR+0e4DmAwU4IJoAwRpANAGCCvCJ2wXcpkcB572atRH8EqgBFAAvhgdB5iMBUACQGQBuAus9oFFoBIBe/6PB9v9D"
        "jz5GyL+t/eHqVwBkB37jfgYA+4ghUKYk0MT9fx6EE8WUQQAORP2/IxoCqBoQAuA1gV52JkH0cZCZuAf0gr8PyN1vJsEZAFMDu0BwCmD80wgAmwGS+g8P/kgA"
        "HiHW/4NI/3Xdf/H9qYtfAnBJBID7MwDwQ8JBpQCq1Wvr/aBZAL4TAOwMd4G++NwCEGkC4BTg1XmvkimgOQwEUkAIwIuhScD5aP1Pf26SUACqCzxholMBiE3g"
        "UXYI1JwC8Nb/aAhAyP/I/SbtuzjqcO7t+4xlAsAsnwIchCEArP0QBiYEiN+7TR+YrAGEAEgAPktqAwMAvEmQl+kawAVggZ8CzpeDIPpO4MlTA/73MwDRARgF"
        "WwDBDMDu/j7k+V/NfPnhPwOA+0jjAIjfhwMAubv3z4Mhhx+gAfhODAKoLtD3kTawqwCfUpMAsAZEACyjR8FecgB4EUwCwmsh5FFAnAAwm+KVACoDnOA1gRwA"
        "ggnAaHjy6yG/AHD9b7q+srWb6noNANCDw6MAvxxMWPteEihzQLcG+AJOg1kF2E7734yC2BQAAvAK2AVa4gBgRkElAC+G5gBQCagUYJrfBQQHAUAG8JQEwDkH"
        "5iYAox+DR38fegTv/zzkVX+m80OXdffF7RL0Nx8CCgByj19t80kFSFj8Ku5/t343UwBeAR6wAhBUgO2foxAQigAbaADISSBbAxgAzCDAghdwE+h5LwN4buoU"
        "0wXyToIRGcBT40rtKZBQB8COgPAbPx6h+z9gwxcVfhfn8f7fXADu82JBzhAgxsIPJqx9VfhzBZDDgN+BLhA1DCi7ANvjAGzbBhTACQHLQoMAchrYAvAiKQCq"
        "A4h6AM8pAKYREcD3v9wEKMV7AHACzG4BgN3fBxQAD6P1/5AX/f3Gzn33h91uvvrbJX8DfycgyAQA7/H/U494ZTtfuP/gbqEAZh70+0AOqFIABUBkFEQIgAXg"
        "1QAAS2ANACOAVACiBpivuoBOCsAAoFsAE9EYiJkDHScBeHKcUwH4HSADQLT/47V9Lg6vfuZq3y4Rn8MIJCgA2OMXCnAw3djCZ1PB3x1QEQCmAF/5bWANQI4a"
        "QAFA5IBeEah2gWfSk0DzFQDA/wYAahJ0wgRfAQAA42J7gI+FAcDx/wHf/xyA+wjv/430vgEgzEAUAH+P353wCa19ZUIBIAAB/39hBAAqQKgGgAIgACC7gC9j"
        "AYAAkBHAA0DOAU1xb4V+1pkDc26CKIUCMOZJdw/QJgCq//tAOP5T/r//4vs87f9bzC6Bf3EBuC8KALHHzxs7iQogMPhOnAvYrSx0HMDqP/P9Rvc46Cd4FwAm"
        "AAyAV+a9Ep4D4D3Al/CNIC/MJM+C6CmA573bQKYQu8BTwOof70wBl8IMEM8AoRbwY/DWLz//f8Cmfzjru8Rx/98y7BLvO7hRFNoODuzx/4L390NrX/+5c9eB"
        "L/9l7eDB/4/ZD6wW+Prrr7/5StsXwOTRMIkDrQPbrImBkFfBwdBly5xusEoGXzIGdgOFFLxoSZiPTWEwhZ8ImeZVghONTZjA47+5E64UjAETAoAyQAzAww+R"
        "AkC0dpO9nwEAZ4BUgMgefxQAG/plANj1r3/tWrd+R+SWuE3r3BtB1XXQ3vNQoWdB5y6eZ68AW7iQeA2APxVnr4ObjN4Eg+8Ag8vgwDuA5gkYs9p5sT8OPgAw"
        "buJEuwFU+oS8CuhJcAbMXgBW6k5/svP+7EK4h/HxXrzl/4ADQA7vkwBgCMp5Ez7xPX6wv086HZwL2/3dv1YWFvy/v6oVFLDfxv7r/5IVXDyKuPdPX/R3sfxV"
        "ZrsvHYC/io+/WvvbXy/5q/hukAClAL/8M3GPP6AAB2zpB/xf9Cu5vRGz//pvZQUeANr3h8Ng4XdJoOITXv6rb5cIDkgE/uYqQPYe/wFSAeSyh9k/sx92/qvw"
        "11z7//XflACjAJKAiw8nAQqAv91HuP+vAbvEiMHffClQAPyC4n58j99TgANm4gvbzn/N+h/k///6Lx0FLgbuP0z+v+RikPhd4rn/r38Leh8CoITgrw4BSgFM"
        "3M/a48cKINb+QWfts+yP2a7/UQJgJQABcFgIuOSSiy8xALhJ3V9jzncBEAwgAu77mwCAne7+JanDf8AZ8oSe/+6A6foz/+8+uPvXzf/+2xFQ+usowCXCjARg"
        "ADLd7wHAU0KEAMoB/okv/6BoIHOAg8TNIP/a+v/+zwLgYgjA4Vz/AgCwuWPdn2B/ucT/HiKgHB/YwD4UK5g2NtOznn2gb9C287svC/5H+R8qwEOHNQOwAPDc"
        "/5Ko9//y178gYwCwD/JHNQC/2nsB3/1PywEuPvx2CY//3P56ya9l5eTIVuba9xQguPa1BPxr5f+oEHAxzAEOYwUovAQy/0v+SoX+vwTtEqsGZCiQOUDyjJfJ"
        "AUQGeJC+MPAHxhHvAxf9j+0DHK4mkF6moPV3iVD/v6X63wIQiAHl8BUuWUPeZsLnO/3BVeMApRy7D/x6heB/Nfqv/8adwMOVAVxi/W87f5d44f8vUbsE5wSe"
        "BJRLm/DRSSKc8FEcSPcT4WP3D/+a9X9oL0B8+q//i3sB6A2gR0ofAfsAhwzA31Dn/xLX+3kA+KuHAFeApAkvdb/DAT3g4RqZMez817928t3AHTvcnUC4C4jf"
        "Bpy3YW18JxDuBbKdQHX58yLvTWjzJiR+Ggo+BPnM9OhGIJ/8HT8KPwSs34EdBZ8AnjBRnQRlu4ClY9FNsGIP8LFS8goYhUho+gsN+f0tCMBf8iiAgAD9D5TL"
        "mvDBe/xmwicrYdwtDgLu2rXbzAOIWQA+CvDNN3YUAM4CyDmAT8RNoYGhwG1wGOCDDeRQKBwF4MMAYBbADoWqsSB6FAC9DzQlOAkwYeJEtUXMH4fVF0KWjn1y"
        "7JPUUUD3HgB7+fODD+EJoPvduU+w9QMbO3HP3ys+7r3kXuLfMACp431mwsdRAEL8dauAFQPrd7JJsOiRwM/R3bAbQrOAaBrYngmftwzcDQ6mwRepYTD3Yug5"
        "+ECwMHsnmHkXwkyAjDfPQkycGJoFt4fBnhxbaieBRo9x5wDhPRD66ld4+4Prf3/nLwuAe5nPhf1FfWYA3BsjIATAd2B/x6qAAuC7zMXPEoAfdu/+YfcPO9d/"
        "zz5Hx0G/MCNAHIGN2QcC0O3w8+A42Mt4HlwNhKKrQWfiM+Ghla/vhVUAqLdBJ6p3YSag02AuAGOJSUDvIqiHXQCoCUBv/cPWLuV93+6WIAQJiCjAAW/Ww1WA"
        "WBiAALAvwImAr/A46Bd2Bmy7VIDEeWAHgCV4HPQlDQC6G1oCAM+DCQSe9wGYOo0CYIJ+GAADAM4ClIL7AN0A8Jh7DwADwF78GMoBcOf/Etr994bsbv1FgIBy"
        "gQkfco//OwNAsE8kzTSJGAA7f9i92zsT9oUzEL7dBIEN5JnAba7/1TuxLAQEboZcrAXgJQzAHPdSkPnqQOD8OVEA4PqfgJ8GdgF40hsEDAkAi/8XP/hQNADc"
        "5/T+L8nh/ns4APcYAu79C4wGMQUI7fEbBfgungLafqAGAB4K/cq9Id5TgOyLYV61CrDMEqD8/zLwP44AngKo5yHlkWDgf/swwHic/U2YEI0ATz5ZStwHFRKA"
        "hx96CNz7R+r/fe7WzyWO/+/9i+/1e4zde48FwFOBgAJE9viVAuym3G9c/gP4MCEACsBXRBL4Oa0A2RHAJoE2BXgZpgDY/wIAfB5EBwAMwNRpngIAAjwA1JWw"
        "FABkBHjYBUD6//4Hgv43APwFr38LwD38l2d333NvEAGgAAcy1r7e6hd7AYT/d5sQ4AGwUwKA7wbD98LAMoBWAOJECFEFEArwEn4k0gNAXwmBTwSGALApAPUu"
        "oBgFLx3jRwB8EgCdBMQAZPufKwCl/mjdQ7tLKYHFABMAFUAn/Acd13/3nRb93UoBvMX/Hf8NpV8j8L1QgN2Ru+FwEUAqwCeeAHzgA7AEAfASlQIQAHgpYFwB"
        "nBrALQIJALAAPOIIgAUgQwDs/j7h/nsCzrcAcAboOFDOnt8/cDAU+C0JPzAAfgjV/LuzANgZOhNm/f/Zhk/JN6K2oZuhKAVYQivAQgeAOQvcI4EUANNwH2AK"
        "8v8E92FI8CicBWCMkwLKu+CQAFgAVAQIJoBgwodY/TG7C+QD9xoMMADfHTxIx3251wN7/VwBftiN174q+agPmQN8n3U7pANAysUgFAAvEwpgzgTKM8EEAHQX"
        "wAdgIjwRHIgAAoBADWAvA3zYpoDqWTfX/0EBQAqQ4H4IAPe+HweEAgRyfrD2DxATQfYLyvmmCiBDgBMBtstCUALwaZ4c8JXFqA/otYEWLXwJXw48B98KEc8B"
        "me/H6xoAKcDTgS6AB0AsBXxY3/+fWgFYAO41yd89OQCAkQCHgAMHiKzPJHsw59MAqLVPxn259rl9L0LA914byC8CPqcUwCkCqRxQKcCSkAKoHODFF20IcPyP"
        "BWA6bALw12F8AMClQE4IGEsAoE8DCwFwUkB9/fsDD8QzQNj9vQQufy/xv1v9cbf44L/vujtOgMoBvO4+vdG3W+QAuzPivgXAhID4sfBQCEhIAXQIsDtAAgDT"
        "B4QZgNj+mbPAI+B5RwCmPgeOhI9HfaB4CsCbwKWBGsC7DFIdB7QAJPlfAHBvSP7v9s0HAOcB5fD+fsYevw4Bsbjvl4FhAEwVaASABGBbEgAmBwQAvLQQpACu"
        "AiwIKMDUqc+5AKgmgIoAT4dyQBKAQA0oUwBx//8DZAZAJABme5dwv1jxFAB3uwjcgwH47kDIiG7PDzoJjMR9oAcmBBj/uxsBMQUIXRCOHohYjBVgMYwAVgFe"
        "JBVgflYOqACYorsAE6IRQOwDBgCA90FD/3MA6AyA9r8EgPQ/bXeJz/fcTUQBXwEy9/htbz8m+9a+VwqQsRlMK8Ann/qvxHkKsGwebgPJEKAnAGwEoBRACYC/"
        "EwQvBRlv3waY6LaB3BQAAfB4IAI87AHwQBQAZ/fvEsr/d4ftLv0FRcC9AgBqwiewx69zgBgA8DsKgB8cBfDbQFABMm+GsRsBbBtgMd4JePnlxXAvUNUAOgNE"
        "CiCnAZ73uwBTHQDU+7DK/+6tQOBtQJQDPK5yQO9GAHMdCAIgoQKUANyby/8WAMSAzQQVAFkD4WqPX+/vx+O+pwDeIzHeTpBRgE+BAqSEAAWAsxOAh4DsjSAv"
        "vLhgTmYK4CmAEQC3D+gLgAbAvRP0Ua8N+FAQgKgAMABc/9+dDMDdhAZ4ChDd4ycA8OI+AOB7AcD3MAeg9oLRjTAbPo0WARvQK3HLPABACrDI5oALzYUwUAFC"
        "jWBPAZw+YHAfwAVgtHMjGM4Aowrg94ARAKnrPwiA0YByesInbY9f5wCRuK/XPne/AGB35I2Iz10APt3waWoj+BVCARa/DKdBXsI5IEcAADAfKMCcNAWgAHiK"
        "BiAeAXgTSD8CRY6BhARADniket8FACWDAADT9c3c4w8A4IQA7nklAUIBQhsBOAS4CkDOAkAFEDnAIqIIeMmtAskcQO0EoCuhprv+1wrgRwD8Opy5FrI0XAQS"
        "NUAGAH/1BEAAkMP/DgB+GDAKkLTHH8oBdruLn+//cvuBAsDfCIgowMZ4H8gBAA8C2zYAlQOEJ4HhHPD4KbgIGO/dDAh2gjwA/DdBH8YpgH4Cho4A3vzfvfkA"
        "uOvuu+4KE6ABsLu9mXv8prcfjvsWA0FAXAHULLgA4LNQCNgWKALk9YCLcBH48uIwAOJOuDk2AoC9wDnENNg0AIDNAceH+4BiFKTURgBxL3goAmAFyIgAYPvn"
        "7rj/hcutRQG4RyvAblrxyT3+73kICMR9sPC/1xYFwC8CAACffJI9DbJMhQCbA5IpQAAA/1LAOAATiatB4SiA2AcuxRsBGQIQACCQAP5FzviF/X8XZV4UQKlg"
        "OXd/P2OP3wIQDAE/WPdDAFQR8JX/Sgy6FnJDZg6IX4lahItAvBWIugBuJ3A+DcDU56aFFIBKAQIKMDqtC+ABEI0Acso35P+7Anb3XXdFNMBXgNgev9rciTod"
        "ul8BsBMD4E8DJSuAmwJaBXiZuhh0oZsDJCjAVEIBJnoK8BQE4EmzFSQAGJ2SAjwIALCTQPdlZABcAXL6X0IQ1ACZAxBrn+71yyqATPxUCMD+9wFAW0F+EZCs"
        "AK+AELAEXwzrAaAUAIcAMAuAi8AsBcAhAAhAOgAPYQASI8C9EACn/XNXloUIKAeufMne41ebOz94i9/3vHR/DAC7E0QB8ElCI1gAsCRUBLhHAjAA8wkA3Gkg"
        "DMAEoggY570PWOrvA/jj4A/bwwAX+xHgbxEATCEfzf0yCUAA/LA7YbZPAqBm/KACaB6+py2mAF/s8HJACoCNJAD6ivBF4EwQVoBFXgQIhgDUB3wOnQYdP8XJ"
        "AcfTJ0L03dAIgMwiUIWAaAaABMBM+ORZ/TEClALsTtvjV/v7eO2D7D8CALUZDBXgs2AI2BY6FrhMhQBYBRLngWEKQAMwnTwT5AMw0QDw1NNPE0UADgFhAB56"
        "8CH0FnB8FwADQCnAoRBQTk74ZM32KT34XieBcO2HvR8HYAexExAOARuIRvAyGQJcBQjkgPJUqBsCnp+PzwU/5zwQ4QEQbgSP0WVgEACvBhAKcH9KCqAngO/y"
        "BSAVAJIAGQJ2Z8z26YTPKkD22rc5wE4EAOgCpQCwLdoHlAAsAwIQaQSKZ8LmhIdBcBloAZiI+kB+EaD3AjUAxE4QHgd+GJwIvi+4D0TUgHbIswwC4CCAc4Dd"
        "aXv8SgGS1r5VgJ0hBfjchoDPskKAlgCcAhoFyMoB1VYQnQROp/pAahbQywGIawFAGwAC8NjjgWEweCXExVkhAEcABUBZ1j8GQMeScpn7+7DkMwMemWvfqwJ8"
        "BcBVQEABcCN4g1cEKAVIbAPEFeC55/ytAAAASAHwQPiTAQBAH/hR92lwcxzo4sQaQG8C3uVWAHfdddehSIBQgMzZPheAlLX//dcQgK80AF/ENoPZLMiGwAMx"
        "xE5AXAFMJ/hFAMACBwDvXPhUey6YUIDxThtg3FPeG7Glo7NzQFMFOjlArAuAALinjAJwlz8dUM7O+CXs8esJn1RzAQjsBHy+3Q8BSgA+cUeCaQUgBSABgPnB"
        "eUAAwERCAchhEAnAGH8c1GsD2bdhLs7IAZ0IwAGAPaC78ppLQBgAao9fb++WFYCv0DCAcT/YDPRCwMYkBSCLwJecLkBIAeaH+4BAASZM9AdCUwCg+oAPQgDI"
        "FOCvMQDKHgH8GBDOAcg9/nwK8LWtAogiwA6EQgVYiyaCg5vB5lowDwCvDZBPAZz3wRwAYgowRlUBozMVAD4OdTFdBFD7APqo1yG4nwJg5+4EE+c77e5e1rrX"
        "y18A8HXKPJijAP69cPROQLoC8N3ABdk5QBiAiRMD86D5c4CHUBKY1Ae8lwTgrkMnQClAoh16CPgqngNkJ4EfgJFwIgegGoFZCkBuBT1L9gHGU2VgHAB5KNCp"
        "AukqIDcAhyYBWgG4f77fSXqPsPU789n6rwLDQPBmEHAx5IbYa/H6ekA1EcxtoXwq1BkFWOgcCbFXw82xq583Aed7T4VOxe/Ejprinwhw1v/YseBuwNLH0fuQ"
        "sA3gvA0rZ8Eupo8DBDIADsCheN9H4Nd7L8D5+XUBk1N/3KSb521gd8VuIO6IdR6MZM9F8g/2EuiiudQVsTNdU1fETpo8ZzK6GxZeE6svih1vbFTMSgnj1wbr"
        "62Af0vYAtvujV0OTdigOj5pQAC7S4mNnbO2XSQG+QgrgTgNu9wTg07WfuAqwYcMGvwtorgZb6N8OtwgpABYAoQBqGBAqwHNaAPBTwUoB6JtBkhXAuR74IXgt"
        "4MWpw4BqEuiuQxYAIAGJOQBs+uXJAb7+niWALAn8GuYARBlI5QBZKcCrry5blpUEuseCXgA5QLAR6D4W/rSdB5pozgSE5sFCOYB/L4Rh4D58MfDfaALuvfdw"
        "VQFuEsCrgO+pnH93pLcfyPf0zj+wr1UV8FVIA1ANoHMAUwRER4KlAoQBwBqAAdC+f96bCH2OAmCCmQl/OlwFeAA8ljUR7AAAU8AwAHcfxhzgbqkAWANi+3w7"
        "QwB8/TXv/H4t/vjaGgbA3Qr4nCJgA3U9WBiABAUwVeALCzwA/Ebgc87l4E/jicCnn87qA4wmtgLIQ0GeAoR3Au6lFeBwAQCaPpn7fGQI+BqS8HUYgOxxEAeA"
        "jaG9QPtU/KKsrSDnofgMBfAAGE9OA+RRgMdAFeBMhCIAUraCDgcAeEewHJjwSZjv8RXga7H6A+YqwFd+HahmggMAbNuY0QhckgTAC24OMD9/DkBMhD7l7QVa"
        "AMLzYKEQcH/GQPg9hz0E3ANDQNp8TzgH+P57goMoAJEcwAsBG+I5QKwRiCYCMwGYNi2YBE48XDnAgw/lDQF/sbdBHvY+gFSA71P3+AEA4YUfCQFf+HdDfB5O"
        "Ardt3BY8FbIsA4CFpP99AKanAuBvBcUAyK8AGWWgBuDuw58DfJ8+30MrQBCFCAA2BMC9QE8BNsbOBUoAliTlADoJnB7PAfIA8FQcgMfpmwFyAfDrVgH3GAX4"
        "/vsfcvT2d2qHf/99PgUAIWBHUhm4bdvG6EBgLAdwawCUA9iJ4DkKAKcKzKEAT+ZWAHg/9H155sEcBbj7rsPSB5AhIA8AqPpLAUB3gb76gkoCwWYwBmBjZB5o"
        "2TKrAC8nKQAMAc9bBZg+PzwNcEgKkBkCKABwFviXOACHJwTkn/DZaRycqgCmDfAVFQJCm0EOAB8EAUjNAYwCUCkgvRmYrgBjAgA85t4NEa0C7sssAw9ZAdwq"
        "IP/27s7M8o/7XrSA3RzgK1oBMpNAPwQsS8wBXqQUYD7MARAA0/IDMC4AQGYOkN0H+Es8ByhjCLjLawWnNfaZu50cILUK+GanDgFf0grwmZMEfkJtBXxANQJx"
        "CFjs5wBkCJgPc4BYJ/jXUQA6B8hSAGog5LDkAOl7O9+rCZ+vv84HgH0n8ku6CAiEAA+AVzNCADUQ5gAw3c0BYhOBoUZQWAFGJ+cADzwYAYDaC7jnsANwdzIA"
        "X6tev5sDpISAr76GBByiAnwQTwLjI6FECPAOBXgKAFvB7lthhAKMLg3eEGf9rwmIKEAwCzzk3cC7cyvA17rXb1Z0htPhh6MAX0QVIBOAVzP6APE2gFUAmAPg"
        "KiASArzd4IwQELwg7MH0JPDXBOCeJAC+1uFfiED+EMAGQlgOEOsE4wjw6YZPiGmAjDIwFgIsAQsIALIV4Gl0Q1jkjsgQAI85D8XgYwGhJDA6D3DPYZ4JTFj7"
        "Kg5kKICnAzIE7PwqCkCOEPBqdh8gHAIWCAmYHj0ZGgkBE00IMF2ASCPocX8exFWAB1wFiAyEHL6hUOJgSHBzx9/jzx8CvkIAfBUF4FMXgG1pAMCjwaG9IP5c"
        "0IJDUgB/L2jcuAQA7NlgTwFEEnDf/UnnAmAIOJQ00DsdGlQAco+fAIBwehoA1LmwHACEysCXIvMAZVGAp1ESSMwEpvQBgmeDMwGgcoB7DsvZUHM4NLC5832k"
        "rEsJAd/wj3wKEAZgQ2IIyMgBDgmAiXYuHOcAZCv48dGPBw+Ho7HQizOuB3BfCLurzNdDUClgZhLocBAEAK17UARyAL7ZmeX/7UkKkLYXED0bng2A439cBZAv"
        "xgZCAJwH8AAAM2EX35+UBf4FAVDmQuBuEoCdCRu7uULA1998883X37A/8oUAnQPog4HbwjPB2v85FOCFeB8gUQGyToZ5AyH+WzG4FQwU4L77M6+IMgCUDQHy"
        "iphAEkiiYHr7sbgvfP+1wIAVgGVRAE8A/OtBsgFYeEgAJM0DjEucCXwkdE8sVoD7MpOAeykADsn/FgDp8O/je/xpIeAbKf/fKAX4hlKAHV/498O4CpCaAyQe"
        "DAwkgeT9IM9OS1eA4EDI4/SLsXg78OI8l4Tdc++h3BF0dxQAsO6/zw+AWvJi7X8jIwC3JAVwAPgk0AYIbAcvzDocTu4FZCnAs88eqgJE3otDc+G5AAD3BOY/"
        "Ixy6J1D19kHdF57wCoeAb5j0fyO/hgfDJAA7IzPBfg7wSY6RQDkWDq6KjyjAiwvocwHkSKBVgImJAyGoDHzcKQPQe2FhALIvCqUuikwjIPByiDwdnHEe0J7z"
        "8RRgp6MA3ygF+IZQgC8TqkCuAJ+k7wZn5wAvUjlAUAGmTcufAzwJron0Q0AsC1Qh4IHoAWFTCOKrYu+5O9dFIZHLossw5euWfN+g9u831hwFSAQgfD3Eq/EQ"
        "gMYBAgdDpqc9GQkAmOgBQD8X9GRkLDx8RUz6TaEOAPfcneO68ODbUfp+gFTzQsDOr7/+JmxODpAUAggF2LDNPRlKK8Dil7MVYHpaCAB7ARMzzgXEy0A4EOIl"
        "ARKA0JOBVDcYXBef477o8Ksx9/z/Lo72MMqPVm4AAAAASUVORK5CYII="
    ),
}


def manifest():
    title = load_services().get("title") or "Homelab"
    return {"name": title, "short_name": "Homelab", "start_url": "/", "scope": "/", "display": "standalone",
            "background_color": "#090b16", "theme_color": "#090b16",
            "icons": [{"src": "/icon-192.png", "sizes": "192x192", "type": "image/png"},
                      {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png"},
                      {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"}]}


STATIC = {"/": "index.html", "/index.html": "index.html"}
CSP = ("default-src 'self'; img-src 'self' https: data:; style-src 'self' 'unsafe-inline'; "
       "script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")


class Handler(SimpleHTTPRequestHandler):
    server_version = "HomelabDashboard"
    sys_version = ""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=APP_DIR, **kwargs)

    def log_message(self, *_):
        pass

    def end_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP)
        super().end_headers()

    # -- helpers
    def _json(self, obj, code=200, cookie=None):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        if cookie is not None:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_BODY:
            raise ValueError("Request too large")
        raw = self.rfile.read(n) if n else b"{}"
        return json.loads(raw.decode("utf-8"))

    def _authed(self):
        cfg = load_config()
        if not cfg.get("password_hash"):
            return False
        jar = http.cookies.SimpleCookie(self.headers.get("Cookie", ""))
        return COOKIE in jar and valid_session(cfg, jar[COOKIE].value)

    def _guard(self):
        """Changes require login + our own header (protects against CSRF)."""
        if self.headers.get("X-Requested-With") != "dashboard":
            self._json({"error": "Rejected"}, 403)
            return False
        if not self._authed():
            self._json({"error": "You need to log in"}, 401)
            return False
        return True

    def _path(self):
        path, _, query = self.path.partition("?")
        params = dict(p.split("=", 1) for p in query.split("&") if "=" in p)
        return path, params

    # -- GET
    def do_GET(self):
        path, q = self._path()
        try:
            if path == "/api/status":
                return self._json(status())
            if path == "/api/services":
                return self._json(_public_services(load_services(), self._authed()))
            if path == "/api/proxmox":
                return self._json(proxmox())
            if path == "/api/me":
                cfg = load_config()
                return self._json({"auth": self._authed(), "hasPassword": bool(cfg.get("password_hash")),
                                   "pve": pve_ready(cfg)})
            if path == "/api/version":
                return self._json(version_info(force=q.get("check") == "1"))
            if path == "/api/update":
                if not self._authed():
                    return self._json({"error": "You need to log in"}, 401)
                return self._json(job_view(int(q.get("since", 0) or 0)))
        except Exception as exc:  # noqa: BLE001
            return self._json({"error": str(exc)}, 500)
        if path in ICONS or path == "/manifest.webmanifest":
            if path in ICONS:
                body, ctype = base64.b64decode("".join(ICONS[path])), "image/png"
            else:
                body, ctype = json.dumps(manifest()).encode(), "application/manifest+json"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "public, max-age=86400")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path in ("/g", "/guest.sh"):
            local = self.connection.getsockname()[0]
            host = self.headers.get("Host", "")
            if not re.fullmatch(r"[A-Za-z0-9.\-]+(:\d{1,5})?", host):
                host = local
            try:
                body = (bootstrap_script(host) if path == "/g" else guest_script(local)).encode()
            except OSError:
                return self.send_error(503, "The dashboard is not fully set up")
            self.send_response(200)
            self.send_header("Content-Type", "text/x-shellscript; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path in STATIC:
            self.path = "/" + STATIC[path]
            return super().do_GET()
        self.send_error(404)

    # -- POST/PUT
    def do_PUT(self):
        path, _ = self._path()
        if path != "/api/services":
            return self.send_error(404)
        if not self._guard():
            return
        try:
            old = {f'{it.get("host")}:{it.get("port") or 161}': it.get("community")
                   for g in load_services().get("groups", []) for it in g.get("items", []) if it.get("type") == "ups"}
            data = validate_services(self._body(), old)
            save_services(data)
            threading.Thread(target=ups_poll_once, daemon=True).start()
            with _status_lock:
                _status_cache["data"] = None
            return self._json({"ok": True, "services": _public_services(data, True)})
        except ValueError as exc:
            return self._json({"error": str(exc)}, 400)

    def do_POST(self):
        path, _ = self._path()
        ip = self.client_address[0]
        try:
            if path == "/api/login":
                if self.headers.get("X-Requested-With") != "dashboard":
                    return self._json({"error": "Rejected"}, 403)
                if login_blocked(ip):
                    return self._json({"error": "Too many attempts. Wait a minute."}, 429)
                cfg = load_config()
                pw = str(self._body().get("password", ""))
                if cfg.get("password_hash") and check_password(pw, cfg["password_hash"]):
                    login_ok(ip)
                    cookie = (f"{COOKIE}={make_session(cfg)}; Path=/; HttpOnly; SameSite=Strict; "
                              f"Max-Age={SESSION_DAYS * 86400}")
                    return self._json({"ok": True}, cookie=cookie)
                login_failed(ip)
                time.sleep(0.8)
                return self._json({"error": "Wrong password"}, 401)
            if path == "/api/logout":
                return self._json({"ok": True}, cookie=f"{COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
            if not self._guard():
                return
            body = self._body()
            if path == "/api/update":
                ids = body.get("ids") or []
                if not isinstance(ids, list) or not all(re.fullmatch(r"\d{1,9}", str(i)) for i in ids) or len(ids) > 200:
                    return self._json({"error": "Invalid machines"}, 400)
                ok, err = start_update(ids)
                return self._json({"ok": True} if ok else {"error": err}, 200 if ok else 409)
            if path == "/api/guests/enroll":
                gid = str(body.get("id", ""))
                if not re.fullmatch(r"\d{1,9}", gid):
                    return self._json({"error": "Invalid machine"}, 400)
                enroll_guest(gid, str(body.get("ip", "")).strip(), _text(body.get("name"), "Name", 60) or gid)
                return self._json({"ok": True})
            if path == "/api/guests/reboot":
                gid = str(body.get("id", ""))
                if not re.fullmatch(r"\d{1,9}", gid):
                    return self._json({"error": "Invalid machine"}, 400)
                try:
                    reboot_guest(gid)
                except ValueError as exc:
                    if str(exc) == "NEEDS_RESETUP":
                        return self._json({"error": "This machine needs the setup command once more to allow reboots",
                                           "needsResetup": True}, 409)
                    raise
                return self._json({"ok": True})
            if path == "/api/guests/autoremove":
                gid = str(body.get("id", ""))
                if not re.fullmatch(r"\d{1,9}", gid):
                    return self._json({"error": "Invalid machine"}, 400)
                return self._json({"ok": True, "removed": autoremove_guest(gid)})
            if path == "/api/guests/check":
                threading.Thread(target=check_pending, daemon=True).start()
                return self._json({"ok": True})
            if path == "/api/ups/test":
                host = str(body.get("host", "")).strip()
                if not HOST_RE.match(host):
                    return self._json({"error": "Enter the IP address of the UPS network card"}, 400)
                try:
                    port = int(body.get("port") or 161)
                except (TypeError, ValueError):
                    port = 0
                if not 1 <= port <= 65535:
                    return self._json({"error": "The port must be between 1 and 65535"}, 400)
                comm = str(body.get("community") or "")
                if not comm:
                    comm = next((it.get("community") for g in load_services().get("groups", []) for it in g.get("items", [])
                                 if it.get("type") == "ups" and it.get("host") == host), None) or "public"
                if len(comm) > 64:
                    return self._json({"error": "The community is too long"}, 400)
                try:
                    return self._json({"ok": True, "ups": ups_read(host, port, comm, "1" if str(body.get("snmpVer")) == "1" else "2c")})
                except (OSError, ValueError, IndexError) as exc:
                    return self._json({"error": f"No answer from {host}: {exc}"}, 502)
            if path == "/api/guests/recheck":
                recheck_versions(wait=True)
                return self._json({"ok": True})
            if path == "/api/guests/update-scripts":
                return self._json({"ok": True, "results": update_scripts()})
            if path == "/api/guests/remove":
                gid = str(body.get("id", ""))
                if not re.fullmatch(r"\d{1,9}", gid):
                    return self._json({"error": "Invalid machine"}, 400)
                remove_guest(gid)
                return self._json({"ok": True})
            if path == "/api/selfupdate":
                cfg = load_config()
                if not cfg.get("github_repo"):
                    return self._json({"error": "No GitHub repository is configured"}, 400)
                with open(UPDATE_REQ, "w") as fh:
                    fh.write("manual\n")
                return self._json({"ok": True})
            if path == "/api/settings":
                with _file_lock:
                    cfg = load_config()
                    if "autoUpdate" in body:
                        cfg["auto_update"] = bool(body["autoUpdate"])
                    write_json(CONFIG, cfg, 0o600)
                return self._json({"ok": True})
        except ValueError as exc:
            return self._json({"error": str(exc)}, 400)
        except Exception as exc:  # noqa: BLE001
            return self._json({"error": str(exc)}, 500)
        self.send_error(404)


# ---------------------------------------------------------------- command line

def cli_set_password():
    pw = sys.stdin.readline().rstrip("\n")
    if len(pw) < 8:
        sys.exit("The password must be at least 8 characters")
    with _file_lock:
        cfg = load_config()
        cfg["password_hash"] = hash_password(pw)
        cfg["session_secret"] = secrets.token_hex(32)  # logs everyone out
        write_json(CONFIG, cfg, 0o600)
    print("Password saved")


def cli_init_config(args):
    with _file_lock:
        cfg = load_config()
        for key in ("github_repo",):
            val = getattr(args, key)
            if val is not None:
                cfg[key] = "" if val == "-" else val
        if args.port_cfg:
            cfg["port"] = int(args.port_cfg)
        cfg.setdefault("auto_update", True)
        cfg.setdefault("session_secret", secrets.token_hex(32))
        write_json(CONFIG, cfg, 0o600)
    print("Configuration saved")


def cli_pve_connect():
    """Reads URL, token ID and secret from stdin (one per line), tests and saves."""
    url = sys.stdin.readline().strip().rstrip("/")
    token_id = sys.stdin.readline().strip()
    secret = sys.stdin.readline().strip()
    if not url.startswith("https://"):
        url = "https://" + url
    if not re.fullmatch(r"[^@\s!]+@[^@\s!]+![A-Za-z0-9_\-.]+", token_id):
        sys.exit("✗ The token ID must look like this: root@pam!dashboard")
    if not re.fullmatch(r"[0-9a-fA-F\-]{36}", secret):
        sys.exit("✗ The secret must be 36 characters, e.g. 1a2b3c4d-....")
    try:
        fp = fetch_fingerprint(url)
    except OSError as exc:
        sys.exit(f"✗ Cannot reach {url}: {exc}")
    test = {"pve_url": url, "pve_token_id": token_id, "pve_token_secret": secret, "pve_fingerprint": fp}
    try:
        nodes = pve_get(test, "/nodes")
        node = nodes[0]["node"]
        guests = [r for r in pve_get(test, "/cluster/resources?type=vm") if not r.get("template")]
    except (PveError, IndexError, KeyError) as exc:
        sys.exit(f"✗ {exc}")
    with _file_lock:
        cfg = load_config()
        cfg.update(test, pve_node=node)
        write_json(CONFIG, cfg, 0o600)
    print(f"FINGERPRINT={fp}")
    print(f"✓ Connected to {node}: {len(guests)} containers/VMs found")


def main():
    ap = argparse.ArgumentParser(description="MorphyDK Homelab dashboard")
    ap.add_argument("--port", type=int)
    ap.add_argument("--bind", default=os.environ.get("BIND", "0.0.0.0"))
    ap.add_argument("--set-password", action="store_true", help="read a new password from stdin")
    ap.add_argument("--init-config", action="store_true")
    ap.add_argument("--github-repo"); ap.add_argument("--port-cfg")
    ap.add_argument("--validate", metavar="FILE", help="validate a services.json")
    ap.add_argument("--pve-connect", action="store_true", help="connect to Proxmox (reads from stdin)")
    args = ap.parse_args()

    if args.set_password:
        return cli_set_password()
    if args.init_config:
        return cli_init_config(args)
    if args.pve_connect:
        return cli_pve_connect()
    if args.validate:
        try:
            validate_services(read_json(args.validate, None))
            print("✓ OK")
        except (ValueError, json.JSONDecodeError) as exc:
            sys.exit(f"✗ {exc}")
        return

    port = args.port or int(load_config().get("port") or os.environ.get("PORT", 8080))
    server = ThreadingHTTPServer((args.bind, port), Handler)
    threading.Thread(target=_recheck_loop, daemon=True).start()
    threading.Thread(target=_check_loop, daemon=True).start()
    threading.Thread(target=_ups_loop, daemon=True).start()
    server.daemon_threads = True
    print(f"MorphyDK Homelab v{version()} running on http://{args.bind}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
