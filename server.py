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
        if data and time.time() - _px["ips_at"] > 90 and not _px["ips_busy"]:
            _px["ips_busy"] = True
            threading.Thread(target=_refresh_ips, args=(cfg, data["node"]["name"], data["guests"]), daemon=True).start()
    out = {"configured": True, "error": err, "pveWeb": cfg["pve_url"].rstrip("/"), "guestScriptV": GUEST_SCRIPT_V,
           "repo": cfg.get("github_repo") or "", "checking": _checking["busy"], "checkedAt": int(_checking["at"] * 1000)}
    if data and not err:
        _cleanup_missing(cfg, {str(g["id"]) for g in data["guests"]})
        cfg = load_config()
    pend = read_json(PENDING, {})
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
