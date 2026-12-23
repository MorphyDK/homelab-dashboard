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
import binascii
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
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zlib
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
DEVICE = "hd_device"            # a remembered device: password only, no code (two-factor login)
SESSION_DAYS = 30
SESSION_SHORT = 12 * 3600       # "remember this device" not ticked (two-factor login)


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
    # A brand-new file with a random name: two writers never share it, and a planted link can't redirect it
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=os.path.dirname(path) or ".")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
            os.fchmod(fh.fileno(), mode)
            if os.geteuid() == 0:  # run as root by the installer: hand the file to the dashboard user
                try:
                    pw = pwd.getpwnam("dashboard")
                    os.fchown(fh.fileno(), pw.pw_uid, pw.pw_gid)
                except KeyError:
                    pass
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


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


def make_session(cfg, seconds=SESSION_DAYS * 86400):
    exp = int(time.time()) + seconds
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


def login_attempt(ip):
    """Counts the attempt BEFORE the password is checked, so many guesses at once can't slip past the lock.
    False = locked for a minute."""
    now = time.time()
    with _fails_lock:
        n, until = _fails.get(ip, (0, 0))
        if until > now:
            return False
        _fails[ip] = (n + 1, now + 60 if n + 1 >= 5 else 0)
        return True


def login_ok(ip):
    with _fails_lock:
        _fails.pop(ip, None)


# ---------------------------------------------------------------- two-factor login (TOTP, optional, off by default)
#
# The standard 6-digit codes of every authenticator app (RFC 6238). Kept in config.json "totp":
# the shared secret, the last code used (a code works only once) and the backup codes as hashes.
#   * The password is always checked first, and every attempt counts towards the login lock.
#   * Someone who has the password still can't guess: after 10 wrong codes in 15 minutes, no codes are
#     accepted from anyone for a while, and the owner gets a message on the phone.
#   * Turning it on or off logs out every other device.
#   * Locked out? setup.sh in the container can turn it off (server.py --2fa-off). The web page never can
#     without the password and a code.

TF_ISSUER = "Homelab Dashboard"
TF_CODES = 10
TF_ABC = "abcdefghjkmnpqrstuvwxyz23456789"             # no 0/o, 1/i/l
TF_MAX_WRONG, TF_WINDOW = 10, 900
_tf_pending = {}                                       # a set-up in progress: {"secret", "at"}
_tf_wrong = []                                         # times of wrong codes that came with the right password
_tf_lock = threading.Lock()


def tf_on(cfg):
    t = cfg.get("totp")
    return isinstance(t, dict) and bool(t.get("secret"))


def totp_at(secret, counter):
    mac = hmac.new(base64.b32decode(secret), int(counter).to_bytes(8, "big"), "sha1").digest()
    o = mac[-1] & 15
    return f"{(int.from_bytes(mac[o:o + 4], 'big') & 0x7FFFFFFF) % 1000000:06d}"


def totp_match(secret, code, now=None, drift=1):
    """The time step a code belongs to, or None. One step of slack either way for clocks that are a little off."""
    step, hit = int((now or time.time()) // 30), None
    for d in range(-drift, drift + 1):
        if hmac.compare_digest(totp_at(secret, step + d), code):
            hit = step + d
    return hit


def tf_clean(code):
    return re.sub(r"[\s\-]", "", str(code or "")).lower()


def _tf_hash(code, salt):
    return hashlib.pbkdf2_hmac("sha256", code.encode(), bytes.fromhex(salt), 100_000).hex()


def tf_new_codes():
    """(codes to show once, what is stored)"""
    codes, salt = ["".join(secrets.choice(TF_ABC) for _ in range(10)) for _ in range(TF_CODES)], secrets.token_hex(16)
    return [f"{c[:5]}-{c[5:]}" for c in codes], {"salt": salt, "codes": [_tf_hash(c, salt) for c in codes]}


def tf_check(code):
    """Checks a code from the app or a backup code, and uses it up. Returns "app", "backup" or None."""
    code = tf_clean(code)
    with _file_lock:
        cfg = load_config()
        if not tf_on(cfg):
            return None
        t = cfg["totp"]
        if re.fullmatch(r"[0-9]{6}", code):
            step = totp_match(t["secret"], code)
            if step is None or step <= int(t.get("last") or 0):       # wrong, or already used
                return None
            t["last"] = step
            how = "app"
        elif re.fullmatch(rf"[{TF_ABC}]{{10}}", code):
            h = _tf_hash(code, t["salt"])
            left = [x for x in t.get("codes") or [] if not hmac.compare_digest(x, h)]
            if len(left) == len(t.get("codes") or []):
                return None
            t["codes"], how = left, "backup"
        else:
            return None
        write_json(CONFIG, cfg, 0o600)
        return how


def tf_try(code, ip):
    """One attempt, counted before it is checked so many at once can't slip through. None = wrong, "blocked" = wait."""
    with _tf_lock:
        _tf_wrong[:] = [x for x in _tf_wrong if time.time() - x < TF_WINDOW]
        if len(_tf_wrong) >= TF_MAX_WRONG:
            return "blocked"
        mark = time.time() + secrets.randbelow(1000) / 1e7
        _tf_wrong.append(mark)
        n = len(_tf_wrong)
    how = tf_check(code)
    if how:
        with _tf_lock:
            _tf_wrong.clear()
        return how
    if n == 4:
        tell("security", "🔐 Wrong login codes", f"Someone at {ip} typed the right password but wrong codes. "
               "If it wasn't you, change your password: setup.sh → 3.", 5, ["warning"], urgent=True)
    return None


def tf_device_new():
    """A signed mark for this device: 30 days without the code. It survives logging out, and is worthless without the password."""
    with _file_lock:
        cfg = load_config()
        if not tf_on(cfg):
            return ""
        if not cfg["totp"].get("dev"):
            cfg["totp"]["dev"] = secrets.token_hex(32)
            write_json(CONFIG, cfg, 0o600)
        val = f"{int(time.time()) + SESSION_DAYS * 86400}.{secrets.token_hex(8)}"
        return f"{val}.{hmac.new(bytes.fromhex(cfg['totp']['dev']), val.encode(), 'sha256').hexdigest()}"


def tf_device_ok(cfg, value):
    key = (cfg.get("totp") or {}).get("dev")
    m = re.fullmatch(r"(([0-9]{10,11})\.[0-9a-f]{16})\.([0-9a-f]{64})", value or "")
    if not key or not m or int(m.group(2)) < time.time():
        return False
    return hmac.compare_digest(hmac.new(bytes.fromhex(key), m.group(1).encode(), "sha256").hexdigest(), m.group(3))


def tf_view(cfg=None):
    cfg = cfg if cfg is not None else load_config()
    t = cfg.get("totp") if tf_on(cfg) else {}
    return {"on": bool(t), "left": len(t.get("codes") or []), "since": t.get("since")}


def tf_begin():
    with _file_lock:
        if tf_on(load_config()):
            raise ValueError("Two-factor login is already on")
    secret = base64.b32encode(secrets.token_bytes(20)).decode()
    _tf_pending.update(secret=secret, at=time.time())
    host = re.sub(r"[^A-Za-z0-9 .\-]", "", str(load_services().get("title") or "").replace("’", "")).strip()[:30] or "Dashboard"
    q = urllib.parse.quote
    uri = f"otpauth://totp/{q(TF_ISSUER)}:{q(host)}?secret={secret}&issuer={q(TF_ISSUER)}"
    return {"secret": " ".join(secret[i:i + 4] for i in range(0, 32, 4)), "uri": uri, "qr": qr_rows(uri)}


def tf_enable(code):
    p = dict(_tf_pending)
    if not p or time.time() - p["at"] > 900:
        raise ValueError("That took more than 15 minutes. Close the window and start again")
    code = tf_clean(code)
    if not re.fullmatch(r"[0-9]{6}", code):
        raise ValueError("Type the 6 digits from the app")
    step = totp_match(p["secret"], code)
    if step is None:
        far = totp_match(p["secret"], code, drift=40)
        if far is not None:
            mins = max(1, round(abs(far - time.time() // 30) / 2))
            raise ValueError(f"The code is right, but the clocks differ by about {mins} min. Check the time on your phone and on the Proxmox host")
        raise ValueError("That code is not right. Wait for the next one in the app and try again")
    codes, stored = tf_new_codes()
    with _file_lock:
        cfg = load_config()
        if tf_on(cfg):
            raise ValueError("Two-factor login is already on")
        cfg["totp"] = {"secret": p["secret"], "last": step, "since": int(time.time()), **stored}
        cfg["session_secret"] = secrets.token_hex(32)              # sessions from before 2FA end now
        write_json(CONFIG, cfg, 0o600)
    _tf_pending.clear()
    return codes


def tf_off():
    with _file_lock:
        cfg = load_config()
        was = cfg.pop("totp", None)
        cfg["session_secret"] = secrets.token_hex(32)
        write_json(CONFIG, cfg, 0o600)
    return bool(was)


# A small QR code maker (byte mode, error correction M, versions 1-10), so the secret never leaves the dashboard.

_QR_M = {1: (10, [(1, 16)]), 2: (16, [(1, 28)]), 3: (26, [(1, 44)]), 4: (18, [(2, 32)]), 5: (24, [(2, 43)]),
         6: (16, [(4, 27)]), 7: (18, [(4, 31)]), 8: (22, [(2, 38), (2, 39)]), 9: (22, [(3, 36), (2, 37)]),
         10: (26, [(4, 43), (1, 44)])}                                            # version: ec per block, [(blocks, data)]
_QR_ALIGN = {1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42],
             9: [6, 26, 46], 10: [6, 28, 50]}


def _qr_mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = (a << 1) ^ (0x11D if a & 128 else 0)
        b >>= 1
    return r


def _qr_ec(data, n):
    gen, root = [1], 1
    for _ in range(n):
        gen = [x ^ _qr_mul(y, root) for x, y in zip(gen + [0], [0] + gen)]
        root = _qr_mul(root, 2)
    rem = [0] * n
    for d in data:
        f = d ^ rem.pop(0)
        rem.append(0)
        rem = [x ^ _qr_mul(g, f) for x, g in zip(rem, gen[1:])]
    return rem


def qr_rows(text):
    """The QR code as rows of "0"/"1" (without the white border)."""
    raw = text.encode()
    for ver, (ecn, groups) in _QR_M.items():
        cap, lenbits = sum(b * d for b, d in groups), 8 if ver < 10 else 16
        if 4 + lenbits + 8 * len(raw) <= cap * 8:
            break
    else:
        raise ValueError("Too long for a QR code")
    bits = "0100" + format(len(raw), f"0{lenbits}b") + "".join(format(b, "08b") for b in raw)
    bits += "0" * min(4, cap * 8 - len(bits))
    bits += "0" * (-len(bits) % 8)
    data = [int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)]
    data += [(0xEC, 0x11)[i % 2] for i in range(cap - len(data))]
    blocks, k = [], 0
    for n, d in groups:
        for _ in range(n):
            blocks.append(data[k:k + d]); k += d
    ecs = [_qr_ec(b, ecn) for b in blocks]
    words = [b[i] for i in range(max(map(len, blocks))) for b in blocks if i < len(b)] + [e[i] for i in range(ecn) for e in ecs]
    stream = "".join(format(w, "08b") for w in words)
    size = 17 + 4 * ver
    m, fixed = [[0] * size for _ in range(size)], [[False] * size for _ in range(size)]
    def put(r, c, v):
        if 0 <= r < size and 0 <= c < size:
            m[r][c], fixed[r][c] = int(v), True
    for r0, c0 in ((0, 0), (0, size - 7), (size - 7, 0)):                         # the three big corners
        for r in range(-1, 8):
            for c in range(-1, 8):
                put(r0 + r, c0 + c, max(abs(r - 3), abs(c - 3)) in (0, 1, 3))
    al = _QR_ALIGN[ver]
    for r0 in al:
        for c0 in al:
            if (r0, c0) not in ((6, 6), (6, size - 7), (size - 7, 6)):
                for r in range(-2, 3):
                    for c in range(-2, 3):
                        put(r0 + r, c0 + c, max(abs(r), abs(c)) != 1)
    for i in range(8, size - 8):
        put(6, i, i % 2 == 0); put(i, 6, i % 2 == 0)
    def fmt(mask):
        v = mask                                                                  # level M = 00
        rem = v << 10
        for i in range(4, -1, -1):
            if rem >> (i + 10) & 1:
                rem ^= 0x537 << i
        b = ((v << 10) | rem) ^ 0x5412
        bit = [b >> i & 1 for i in range(15)]
        for i in range(6):
            put(i, 8, bit[i])
        put(7, 8, bit[6]); put(8, 8, bit[7]); put(8, 7, bit[8])
        for i in range(9, 15):
            put(8, 14 - i, bit[i])
        for i in range(8):
            put(8, size - 1 - i, bit[i])
        for i in range(8, 15):
            put(size - 15 + i, 8, bit[i])
        put(size - 8, 8, 1)
    fmt(0)
    if ver >= 7:
        rem = ver << 12
        for i in range(5, -1, -1):
            if rem >> (i + 12) & 1:
                rem ^= 0x1F25 << i
        b = (ver << 12) | rem
        for i in range(18):
            put(i // 3, size - 11 + i % 3, b >> i & 1); put(size - 11 + i % 3, i // 3, b >> i & 1)
    pos, up, c = [], True, size - 1
    while c > 0:
        if c == 6:
            c -= 1
        for r in (range(size - 1, -1, -1) if up else range(size)):
            pos += [(r, x) for x in (c, c - 1) if not fixed[r][x]]
        up, c = not up, c - 2
    for (r, c), v in zip(pos, stream + "0" * 7):
        m[r][c] = int(v)
    rules = [lambda r, c: (r + c) % 2, lambda r, c: r % 2, lambda r, c: c % 3, lambda r, c: (r + c) % 3,
             lambda r, c: (r // 2 + c // 3) % 2, lambda r, c: r * c % 2 + r * c % 3,
             lambda r, c: (r * c % 2 + r * c % 3) % 2, lambda r, c: ((r + c) % 2 + r * c % 3) % 2]
    def score(g):
        s = 0
        for lines in (g, list(zip(*g))):
            for ln in lines:
                t = "".join(map(str, ln))
                s += sum(len(x) - 2 for x in re.findall(r"0{5,}|1{5,}", t))
                s += 40 * (len(re.findall(r"(?=00001011101|10111010000)", t)))
        s += 3 * sum(g[r][c] == g[r][c + 1] == g[r + 1][c] == g[r + 1][c + 1] for r in range(size - 1) for c in range(size - 1))
        return s + 10 * int(abs(sum(map(sum, g)) * 20 / size / size - 10))
    best, base = None, [row[:] for row in m]
    for i, rule in enumerate(rules):
        for r, c in pos:
            m[r][c] = base[r][c] ^ (rule(r, c) == 0)
        fmt(i)
        s = score(m)
        if best is None or s < best[0]:
            best = (s, ["".join(map(str, row)) for row in m])
    return best[1]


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
            port = it.get("port") or (161 if it.get("type") in ("ups", "synology") else 80 if it.get("type") == "pihole" else 8007 if it.get("type") == "pbs" else 0)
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
            if it.get("type") in ("ups", "synology"):
                if not host:
                    raise ValueError(f"{where} needs the IP address of the " + ("NAS" if it.get("type") == "synology" else "UPS network card"))
                comm = it.get("community")
                if comm in (None, ""):
                    comm = (old_comm or {}).get(f"{host}:{port or 161}", "")
                comm = _text(comm, f"The SNMP community of {where}", 64) or "public"
                if not re.match(r"^[\x21-\x7e]+$", comm):
                    raise ValueError(f"The SNMP community of {where} may not contain spaces or special characters")
                item.update(type=it.get("type"), port=port or 161, community=comm,
                            snmpVer="1" if str(it.get("snmpVer")) == "1" else "2c")
            elif it.get("type") == "pbs":
                if not host:
                    raise ValueError(f"{where} needs the IP address of the backup server")
                item.update(type="pbs", port=port or 8007)      # the token and its secret are kept in config.json, never here
            elif it.get("type") == "pihole":
                if not host:
                    raise ValueError(f"{where} needs the IP address of the Pi-hole")
                item.update(type="pihole", port=port or 80)   # the app password is kept in config.json, never here
            elif it.get("pihole") is True:
                if not host:
                    raise ValueError(f"{where} needs an IP address to show Pi-hole's numbers")
                item["pihole"] = True                           # service card that also shows Pi-hole's numbers
            if it.get("wol") is False:
                item["wol"] = False                             # power button switched off on purpose
            elif it.get("wol") is True and item.get("host"):
                item["wol"] = True                              # power button (Wake-on-LAN) when it is off
                mac = norm_mac(it.get("mac"))
                if it.get("mac") and not mac:
                    raise ValueError(f"{where}: the MAC address must look like 00:11:32:AB:CD:EF")
                if mac:
                    item["mac"] = mac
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
            if it.get("type") in ("ups", "synology"):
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


def snmp_get(host, port, community, version, oids, timeout=2.0, retries=1, _pdu=0xA0, _list=False):
    """Returns {oid: value}. Values: int, str, or None (missing). Raises OSError on no answer.
    Only GET and GETNEXT (reading) are ever sent - there is no SET in this code."""
    ver = 0 if version == "1" else 1
    reqid = int.from_bytes(os.urandom(3), "big")
    binds = b"".join(_tlv(0x30, _ber_oid(o) + b"\x05\x00") for o in oids)
    pdu = _tlv(_pdu, _ber_int(reqid) + _ber_int(0) + _ber_int(0) + _tlv(0x30, binds))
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
                    out, k = [], 0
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
                            val = None                     # NULL / noSuchObject / noSuchInstance / endOfMibView
                        out.append((_oid_str(ob), val, vt))
                    return out if _list else {o: v for o, v, _ in out}
            except socket.timeout:
                continue
    raise OSError("no answer (check IP, community and that SNMP is on)")


def snmp_walk(host, port, community, version, base, limit=400):
    """Reads a whole SNMP table with GETNEXT. Returns [(oid, value)] under `base`."""
    out, oid = [], base
    while len(out) < limit:
        try:
            got = snmp_get(host, port, community, version, [oid], _pdu=0xA1, _list=True)
        except LookupError:                                # v1: noSuchName = end of the MIB
            break
        if not got:
            break
        nxt, val, vt = got[0]
        if vt == 0x82 or not nxt.startswith(base + "."):
            break
        out.append((nxt, val))
        oid = nxt
    return out


# ---------------------------------------------------------------- Synology NAS via SNMP (read-only, SYNOLOGY-*-MIB)
_SYN = "1.3.6.1.4.1.6574."
SYN_OIDS = {"status": _SYN + "1.1.0", "temp": _SYN + "1.2.0", "power": _SYN + "1.3.0",
            "fan": _SYN + "1.4.1.0", "cpuFan": _SYN + "1.4.2.0", "model": _SYN + "1.5.1.0",
            "dsm": _SYN + "1.5.3.0", "upgrade": _SYN + "1.5.4.0"}
DISK_STATUS = {1: "normal", 2: "initialized", 3: "not initialized", 4: "system partition failed", 5: "crashed"}
RAID_STATUS = {1: "normal", 2: "repairing", 3: "migrating", 4: "expanding", 5: "deleting", 6: "creating",
               7: "raid syncing", 8: "raid parity checking", 9: "raid assembling", 10: "canceling",
               11: "degraded", 12: "crashed", 13: "data scrubbing", 14: "raid deploying", 15: "raid undeploying",
               16: "raid mount cache", 17: "raid unmount cache", 18: "raid expanding unfinished SHR",
               19: "raid convert SHR to pool", 20: "raid migrate SHR1 to SHR2", 21: "raid unknown status"}


def _table(rows, base):
    """[(oid, val)] -> {index: {column: val}}"""
    t = {}
    for oid, val in rows:
        rest = oid[len(base) + 1:].split(".")
        if len(rest) >= 2:
            t.setdefault(rest[1], {})[int(rest[0])] = val
    return t


def syno_read(host, port, community, version):
    raw = {}
    try:
        raw = snmp_get(host, port, community, version, list(SYN_OIDS.values()))
    except LookupError:                                     # v1: one missing OID fails all; ask one by one
        for o in SYN_OIDS.values():
            try:
                raw.update(snmp_get(host, port, community, version, [o], retries=0))
            except (LookupError, OSError):
                raw[o] = None
    v = {k: raw.get(o) for k, o in SYN_OIDS.items()}
    if v["status"] is None and v["model"] is None:
        raise OSError("this does not look like a Synology (no Synology SNMP data)")
    dbase, rbase = _SYN + "2.1.1", _SYN + "3.1.1"
    disks = _table(snmp_walk(host, port, community, version, dbase), dbase)
    raids = _table(snmp_walk(host, port, community, version, rbase), rbase)
    return {
        "ok": True, "model": v["model"] or "Synology", "dsm": v["dsm"] or "", "temp": v["temp"],
        "status": "normal" if v["status"] == 1 else "failed" if v["status"] == 2 else "unknown",
        "power": "normal" if v["power"] in (1, None) else "failed",
        "fans": "normal" if all(x in (1, None) for x in (v["fan"], v["cpuFan"])) else "failed",
        "upgrade": v["upgrade"] == 1,
        "disks": [{"name": str(c.get(2) or f"Disk {i}"), "model": str(c.get(3) or "").strip(),
                   "status": DISK_STATUS.get(c.get(5), "unknown"), "temp": c.get(6)}
                  for i, c in sorted(disks.items(), key=lambda x: int(x[0]))][:24],
        "pools": [{"name": str(c.get(2) or f"Pool {i}"), "status": RAID_STATUS.get(c.get(3), "unknown"),
                   "free": c.get(4), "total": c.get(5)}
                  for i, c in sorted(raids.items(), key=lambda x: int(x[0]))][:12],
    }


# ---------------------------------------------------------------- any other NAS via standard SNMP (read-only)
# QNAP, TrueNAS, Unraid, ASUSTOR, OpenMediaVault ... all answer the standard SNMPv2-MIB and HOST-RESOURCES-MIB.
# That gives: what it is, uptime and the space used on each volume. Disk and pool health are not in the standard
# MIBs, so this card never claims anything about them.
_HR = "1.3.6.1.2.1.25.2.3.1"
SKIP_MOUNTS = ("/boot", "/dev", "/proc", "/sys", "/run", "/tmp", "/var", "/etc", "/usr", "/snap", "/mnt/.ix", "/.")


def nas_vendor(descr):
    d = (descr or "").lower()
    for key, name in (("synology", "Synology"), ("qnap", "QNAP"), ("truenas", "TrueNAS"), ("freenas", "TrueNAS"),
                      ("unraid", "Unraid"), ("asustor", "ASUSTOR"), ("openmediavault", "OpenMediaVault"),
                      ("terramaster", "TerraMaster"), ("ugreen", "UGREEN"), ("freebsd", "FreeBSD"), ("linux", "Linux")):
        if key in d:
            return name
    return "NAS"


def generic_nas_read(host, port, community, version):
    sysv = snmp_get(host, port, community, version, ["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0", "1.3.6.1.2.1.1.5.0"])
    descr, ticks, sname = sysv.get("1.3.6.1.2.1.1.1.0"), sysv.get("1.3.6.1.2.1.1.3.0"), sysv.get("1.3.6.1.2.1.1.5.0")
    if descr is None and ticks is None:
        raise OSError("no standard SNMP data from this machine")
    cols = {}
    for c in (3, 4, 5, 6):                                  # descr, allocation units, size, used
        for oid, val in snmp_walk(host, port, community, version, f"{_HR}.{c}", limit=300):
            cols.setdefault(oid.rsplit(".", 1)[-1], {})[c] = val
    vols = []
    for row in cols.values():
        name, unit, size, used = row.get(3), row.get(4), row.get(5), row.get(6)
        if not isinstance(name, str) or not name.startswith("/") or not all(isinstance(x, int) for x in (unit, size, used)):
            continue
        if name == "/" or name.startswith(SKIP_MOUNTS):
            continue
        total, usedb = size * unit, used * unit
        if total < 20 * 1024 ** 3:                         # skip small system partitions
            continue
        vols.append({"name": name, "total": total, "free": max(0, total - usedb)})
    vols.sort(key=lambda v: v["name"])
    top = [v for v in vols if not any(v["name"].startswith(o["name"].rstrip("/") + "/") for o in vols if o is not v)]
    top.sort(key=lambda v: -v["total"])
    os_txt = re.sub(r"\s+", " ", str(descr or "")).strip()
    return {"ok": True, "generic": True, "vendor": nas_vendor(os_txt), "model": str(sname or "")[:60] or nas_vendor(os_txt),
            "os": os_txt[:120], "uptime": int(ticks // 100) if isinstance(ticks, int) else None,
            "status": "unknown", "power": "unknown", "fans": "unknown", "temp": None, "upgrade": False,
            "disks": [], "pools": [], "volumes": top[:6]}


def nas_read(host, port, community, version):
    """A NAS card: the full Synology reading when it is a Synology, otherwise the standard reading."""
    try:
        return syno_read(host, port, community, version)
    except OSError as exc:
        if "does not look like a Synology" not in str(exc):
            raise
    return generic_nas_read(host, port, community, version)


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
            if it.get("type") in ("ups", "synology") and it.get("host"):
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
            read = nas_read if it.get("type") == "synology" else ups_read
            r = read(host, int(port), it.get("community") or "public", it.get("snmpVer") or "2c")
            r["kind"] = it.get("type")
            return key, r
        except (OSError, ValueError, IndexError) as exc:
            return key, {"ok": False, "error": str(exc) or exc.__class__.__name__}
        except LookupError as exc:                          # the device answered, but with an SNMP error code
            return key, {"ok": False, "error": f"The device answered with an SNMP error ({exc})"}
    results = {}
    if targets:
        with ThreadPoolExecutor(max_workers=min(4, len(targets))) as pool:
            results = dict(pool.map(one, targets.items()))
    now = int(time.time())
    with _ups_lock:
        for key, r in results.items():
            r["at"] = now
            if r.get("kind") != "synology":
                _ups_note(key, r, now)
        _ups["data"] = {**_pih["last"], **results}   # keep the Pi-hole readings (read on their own cadence)


# ---------------------------------------------------------------- Pi-hole (v6 API, read-only)
#
# The app password lives in config.json ("pihole_pw", key host:port), readable only by the dashboard
# user, never in services.json and never sent to the browser. Pi-hole app sessions cannot change
# Pi-hole's settings. The session ID is reused so Pi-hole's session slots are not used up.

PIHOLE_EVERY = 30      # seconds between readings of the same Pi-hole
_pih = {"sid": {}, "at": {}, "last": {}}


def is_pihole(it):
    """A card that shows Pi-hole's numbers at the top: an ordinary service card with "pihole": true
    (it keeps its normal up/down check), or the older separate type "pihole"."""
    return isinstance(it, dict) and (it.get("type") == "pihole" or (it.get("pihole") is True and not it.get("type")))


def pihole_key(it):
    return f'{it.get("host")}:{it.get("port") or 80}'


def pihole_pw(key, cfg=None):
    pws = (cfg if cfg is not None else load_config()).get("pihole_pw") or {}
    return pws.get(key, "") if isinstance(pws, dict) else ""


def _pih_call(base, path, method="GET", body=None, sid=None):
    req = urllib.request.Request(base + path, method=method,
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json", "Accept": "application/json",
                                          "User-Agent": "homelab-dashboard", **({"X-FTL-SID": sid} if sid else {})})
    ctx = ssl._create_unverified_context() if base.startswith("https") else None   # Pi-hole's own certificate is self-signed
    try:
        with urllib.request.urlopen(req, timeout=6, context=ctx) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read() or b"{}")
        except ValueError:
            return exc.code, {}


def pihole_read(host, port, pw, key=None):
    """Pi-hole v6: log in with the app password (reusing the session), then read the summary."""
    key = key or f"{host}:{port}"
    base = f"{'https' if int(port) in (443, 8443) else 'http'}://{host}:{port}"
    def login():
        code, d = _pih_call(base, "/api/auth", "POST", {"password": pw})
        ses = d.get("session") or {}
        if code == 404:
            raise ValueError("This does not look like Pi-hole v6 (no /api). Pi-hole v5 is not supported")
        if not ses.get("valid"):
            raise ValueError("Wrong app password" if pw else "This Pi-hole needs an app password")
        _pih["sid"][key] = ses.get("sid")
    if key not in _pih["sid"]:
        login()
    code, summ = _pih_call(base, "/api/stats/summary", sid=_pih["sid"].get(key))
    if code == 401:
        _pih["sid"].pop(key, None)
        login()
        code, summ = _pih_call(base, "/api/stats/summary", sid=_pih["sid"].get(key))
    if code != 200:
        raise ValueError(f"Pi-hole answered {code}")
    _, blk = _pih_call(base, "/api/dns/blocking", sid=_pih["sid"].get(key))
    q, cl, gr = summ.get("queries") or {}, summ.get("clients") or {}, summ.get("gravity") or {}
    num = lambda v: v if isinstance(v, (int, float)) and not isinstance(v, bool) else None
    pct = num(q.get("percent_blocked"))
    return {"ok": True, "kind": "pihole", "blocking": str(blk.get("blocking") or "unknown"),
            "timer": num(blk.get("timer")), "total": num(q.get("total")), "blocked": num(q.get("blocked")),
            "percent": round(pct, 1) if pct is not None else None, "clients": num(cl.get("active")),
            "domains": num(gr.get("domains_being_blocked"))}


def _pihole_flags(data):
    """For a logged-in user: mark which Pi-hole cards have an app password saved (the password itself never leaves)."""
    cfg = load_config()
    for g in data.get("groups", []):
        for it in g.get("items", []):
            if is_pihole(it):
                it["pwSet"] = bool(pihole_pw(pihole_key(it), cfg))
            elif it.get("type") == "pbs":                       # the token's name is no secret; the secret never leaves
                sec = pbs_secrets(cfg).get(pbs_key(it)) or {}
                it["pwSet"], it["pbsToken"] = bool(sec.get("secret")), sec.get("token") or ""
    return data


def _pihole_targets():
    seen = {}
    for g in load_services().get("groups", []):
        for it in g.get("items", []):
            if is_pihole(it) and it.get("host"):
                seen[pihole_key(it)] = it
    return seen


def pihole_poll(force=False):
    """Read every Pi-hole at most every PIHOLE_EVERY seconds; returns {key: reading}."""
    cfg, now, out = load_config(), time.time(), {}
    for key, it in _pihole_targets().items():
        if force or now - _pih["at"].get(key, 0) >= PIHOLE_EVERY or key not in _pih["last"]:
            host, port = key.rsplit(":", 1)
            try:
                r = pihole_read(host, int(port), pihole_pw(key, cfg), key)
            except (OSError, ValueError) as exc:
                r = {"ok": False, "kind": "pihole", "error": str(getattr(exc, "reason", "") or exc) or exc.__class__.__name__}
            r["at"] = int(now)
            _pih["last"][key], _pih["at"][key] = r, now
        out[key] = _pih["last"][key]
    for key in list(_pih["last"]):
        if key not in out:
            _pih["last"].pop(key, None); _pih["sid"].pop(key, None)
    return out


# ---------------------------------------------------------------- Proxmox Backup Server (read-only API)
#
# One question: can I trust my backups? Space, verify results, cleanup (garbage collection) and failed jobs.
# Only GET is ever sent. The token's secret lives in config.json ("pbs", key host:port), never in services.json
# and never in the browser. The certificate is pinned when the card is set up, and the secret is only sent
# after the certificate has been checked. A pinned certificate is replaced only when the owner says so.

PBS_EVERY = 60             # space, cleanup and jobs
PBS_TASKS_EVERY = 300      # what has run the last 7 days
PBS_SNAPS_EVERY = 6 * 3600   # every backup's verify result (sooner when a verify job has just finished)
PBS_TOKEN_RE = re.compile(r"[^@\s!:]{1,64}@[A-Za-z0-9_.\-]{1,32}![A-Za-z0-9_.\-]{1,64}")
PBS_SECRET_RE = re.compile(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
FP_RE = re.compile(r"([0-9A-F]{2}:){31}[0-9A-F]{2}")
_pbs = {"last": {}, "st": {}}
_pbs_wake = threading.Event()


class PbsError(Exception):
    """why: down (no answer), auth, perm, cert (fingerprint differs), setup (no token yet), api"""
    def __init__(self, why, text, fp=None):
        super().__init__(text)
        self.why, self.fp = why, fp


def pbs_key(it):
    return f'{it.get("host")}:{it.get("port") or 8007}'


def pbs_secrets(cfg=None):
    d = (cfg if cfg is not None else load_config()).get("pbs")
    return d if isinstance(d, dict) else {}


def pbs_get(c, path, timeout=20):
    """GET against the PBS API. The certificate must match the pinned one, otherwise the secret is never sent."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    conn = http.client.HTTPSConnection(c["host"], int(c["port"]), context=ctx, timeout=timeout)
    try:
        conn.connect()
        fp = ":".join(f"{b:02X}" for b in hashlib.sha256(conn.sock.getpeercert(binary_form=True)).digest())
        if fp != c.get("fp"):
            raise PbsError("cert", "The certificate of the backup server has changed. If you renewed it yourself, "
                                   "open the card in Edit and press Test connection", fp)
        conn.request("GET", "/api2/json" + path, headers={"Authorization": f"PBSAPIToken={c['token']}:{c['secret']}"})
        r = conn.getresponse()
        body = r.read(64 * 1024 * 1024)
        if r.status == 401:
            raise PbsError("auth", "The backup server says no: wrong token name or secret, or the token has been deleted")
        if r.status == 403:
            raise PbsError("perm", "The token may not read this. Give it the role Audit on path /")
        if r.status >= 400:
            raise PbsError("api", f"The backup server answered with error {r.status}")
        return json.loads(body).get("data")
    except ssl.SSLError as exc:
        raise PbsError("down", f"No secure connection to {c['host']}:{c['port']} ({exc.reason or exc}). Is it the right port? PBS uses 8007") from None
    except (OSError, http.client.HTTPException) as exc:
        raise PbsError("down", f"No answer from {c['host']}:{c['port']} ({exc})") from None
    except (ValueError, AttributeError):
        raise PbsError("api", "That does not look like a Proxmox Backup Server") from None
    finally:
        conn.close()


def pbs_test(host, port, token, secret, fp=None):
    """For the card's dialog: connects, checks what the token may do and says exactly what is missing."""
    if not fp:
        try:
            fp = fetch_fingerprint(f"https://{host}:{port}")
        except ssl.SSLError:
            raise PbsError("down", f"{host}:{port} does not speak https. PBS uses port 8007") from None
        except OSError as exc:
            raise PbsError("down", f"No answer from {host}:{port} ({exc})") from None
    c = {"host": host, "port": port, "token": token, "secret": secret, "fp": fp}
    ver = pbs_get(c, "/version") or {}
    if not isinstance(ver, dict) or not ver.get("version"):
        raise PbsError("api", "That does not look like a Proxmox Backup Server")
    perms = pbs_get(c, "/access/permissions") or {}
    have = {p for d in perms.values() if isinstance(d, dict) for p in d} if isinstance(perms, dict) else set()
    root = set((perms.get("/") or {})) if isinstance(perms, dict) else set()
    if "Datastore.Audit" not in have:
        raise PbsError("perm", "The token and secret are right, but the token has no access yet: do step 2 (role Audit on path /)")
    stores = [s for s in pbs_get(c, "/status/datastore-usage") or [] if isinstance(s, dict)]
    warn = []
    more = sorted(p for p in have if not p.endswith(".Audit"))
    if more:
        warn.append("The token can do more than read. Give it only the role Audit in step 2, then nothing can go wrong")
    if "Sys.Audit" not in root:
        warn.append("The token can't see all jobs. Use path / and role Audit in step 2 to see failed jobs too")
    return {"fp": fp, "version": str(ver["version"]), "warn": warn,
            "stores": [{"name": str(s.get("store")), "used": s.get("used"), "total": s.get("total")} for s in stores]}


_PBS_JOBS = {"verificationjob": "Verify job", "verify": "Verify", "syncjob": "Sync job", "sync": "Sync", "prunejob": "Prune job",
             "prune": "Prune", "garbage_collection": "Cleanup", "backup": "Backup", "tape-backup": "Tape backup",
             "tape-backup-job": "Tape backup"}


def _pbs_state_bad(state):
    s = str(state or "")
    return bool(s) and s not in ("OK", "unknown") and not s.startswith("WARNINGS") and "abort" not in s.lower()


def pbs_failed_jobs(tasks):
    """Jobs whose LATEST run failed. A backup that failed and then succeeded is not a problem any more."""
    latest = {}
    for t in tasks if isinstance(tasks, list) else []:
        if not isinstance(t, dict) or not t.get("endtime") or t.get("worker_type") not in _PBS_JOBS or not t.get("status"):
            continue
        k = (t["worker_type"], str(t.get("worker_id") or ""))
        if k not in latest or t["endtime"] > latest[k]["endtime"]:
            latest[k] = t
    out = []
    for (typ, wid), t in sorted(latest.items(), key=lambda x: -x[1]["endtime"]):
        if _pbs_state_bad(t["status"]):
            m = re.search(r"\b(vm|ct|host)/([A-Za-z0-9_.\-]+)", wid) if typ == "backup" else None
            what = f"Backup of {m.group(1).upper() if m.group(1) != 'host' else 'host'} {m.group(2)}" if m else _PBS_JOBS[typ]
            store = "" if m else wid.split(":", 1)[0]
            text = f"{what} failed" + (f" ({store})" if store else "")
            if not any(o["text"] == text for o in out):
                out.append({"text": text, "type": typ, "at": int(t["endtime"]), "msg": str(t["status"])[:200]})
    return out[:12]


def _pbs_snaps(c, store):
    """Counts the verify results of every backup in a datastore, namespaces included."""
    q = urllib.parse.quote
    spaces = [""]
    try:
        spaces = [str(n.get("ns") or "") for n in pbs_get(c, f"/admin/datastore/{q(store, safe='')}/namespace") or []][:50] or [""]
    except PbsError as exc:
        if exc.why in ("down", "cert", "auth"):
            raise
    r = {"ok": 0, "bad": 0, "none": 0, "badList": [], "guests": {}}      # guests: namespace -> machine id -> newest backup
    for ns in spaces:
        rows = pbs_get(c, f"/admin/datastore/{q(store, safe='')}/snapshots" + (f"?ns={q(ns, safe='')}" if ns else ""), timeout=90) or []
        for s in rows:
            if s.get("backup-type") in ("ct", "vm") and s.get("size") is not None:     # no size yet = still being written
                g = r["guests"].setdefault(ns, {})
                g[str(s.get("backup-id"))] = max(g.get(str(s.get("backup-id")), 0), int(s.get("backup-time") or 0))
            v = (s.get("verification") or {}).get("state")
            r["ok" if v == "ok" else "bad" if v == "failed" else "none"] += 1
            if v == "failed" and len(r["badList"]) < 10:
                r["badList"].append({"id": f'{s.get("backup-type")}/{s.get("backup-id")}'[:60], "at": int(s.get("backup-time") or 0)})
    return r


def pbs_read(c, st):
    """One reading. st remembers the slower parts (jobs, verify results) between readings."""
    now = time.time()
    st["ip"] = _ip_of(c["host"])
    usage = [s for s in pbs_get(c, "/status/datastore-usage") or [] if isinstance(s, dict)]
    if not usage:                            # an empty list is also what a token WITHOUT access gets: never call that healthy
        perms = pbs_get(c, "/access/permissions")
        if not any("Datastore.Audit" in d for d in (perms.values() if isinstance(perms, dict) else []) if isinstance(d, dict)):
            raise PbsError("perm", "The token has lost its access. Give it the role Audit on path / in the backup server")
    def part(name, every, fn):
        """A slower or optional part: kept between readings, and left as it was when it can't be read."""
        if now - st.get(name + "At", 0) >= every:
            try:
                st[name] = fn()
                st[name + "At"] = now
            except PbsError as exc:
                if exc.why in ("down", "cert", "auth"):
                    raise
                st.setdefault(name, None)
                st[name + "At"] = now - every + min(every, 600)
        return st.get(name)
    ver = part("ver", 3600, lambda: str((pbs_get(c, "/version") or {}).get("version") or ""))
    gcs = part("gc", 0, lambda: {g.get("store"): g for g in pbs_get(c, "/admin/gc") or []}) or {}
    vjobs = part("vjobs", 300, lambda: [j.get("store") for j in pbs_get(c, "/admin/verify") or []])
    tasks = part("tasks", PBS_TASKS_EVERY, lambda: [
        {k: t.get(k) for k in ("worker_type", "worker_id", "endtime", "status")}
        for t in pbs_get(c, f"/nodes/localhost/tasks?limit=2000&since={int(now) - 7 * 86400}", timeout=60) or []])
    apt = part("apt", 3600, lambda: len(pbs_get(c, "/nodes/localhost/apt/update") or []))
    fails = pbs_failed_jobs(tasks)
    seen_verify = max((int(t["endtime"]) for t in tasks or [] if str(t.get("worker_type")).startswith("veri") and t.get("endtime")), default=0)
    done = [int(t["endtime"]) for t in tasks or [] if t.get("worker_type") == "backup" and t.get("endtime") and t.get("status") == "OK"]
    seen_backup = max(done, default=0)
    old = st.setdefault("full", set())
    stores, issues = [], []
    for u in sorted(usage, key=lambda x: str(x.get("store"))):
        name = str(u.get("store"))[:60]
        if u.get("error"):
            stores.append({"name": name, "error": str(u["error"])[:200]})
            issues.append(f"{name} can't be read")
            continue
        total, used = u.get("total") or 0, u.get("used") or 0
        full = u.get("estimated-full-date")
        sn = st.setdefault("snaps", {}).get(name)
        if not sn or now - sn["at"] >= PBS_SNAPS_EVERY or seen_verify > sn["at"] - 60 and now - sn["at"] >= 120 and seen_verify != sn["seen"] \
                or seen_backup > sn["at"] - 60 and now - sn["at"] >= 1800:     # new backups: count again, at most every half hour
            try:
                sn = {**_pbs_snaps(c, name), "at": now, "seen": seen_verify}
                st["snaps"][name] = sn
            except PbsError as exc:
                if exc.why in ("down", "cert", "auth") and not sn:
                    raise
        g = gcs.get(name) or {}
        gc = {"at": g.get("last-run-endtime"), "state": g.get("last-run-state"), "next": g.get("next-run"),
              "schedule": g.get("schedule"), "removed": g.get("removed-bytes")} if g else None
        s = {"name": name, "total": total, "used": used, "full": full if isinstance(full, int) else None, "gc": gc,
             "verify": {k: sn[k] for k in ("ok", "bad", "none", "badList")} if sn else None,
             "verifyJob": None if vjobs is None else name in vjobs}
        stores.append(s)
        pct = used / total * 100 if total else 0
        if pct >= 90 or (name in old and pct >= 87):         # a little slack, so it doesn't come and go around 90 %
            old.add(name)
            issues.append(f"{name} is almost full")
        else:
            old.discard(name)
        if sn and sn["bad"]:
            issues.append(f"{sn['bad']} damaged backup{'s' if sn['bad'] != 1 else ''} in {name}")
        if gc and _pbs_state_bad(gc["state"]) and not any(f["type"] == "garbage_collection" and f"({name})" in f["text"] for f in fails):
            issues.append(f"Cleanup failed ({name})")
    issues += [f["text"] for f in fails]
    last = max([seen_backup] + [at for sn in st.get("snaps", {}).values() for g in sn["guests"].values() for at in g.values()])
    return {"ok": True, "kind": "pbs", "version": ver or "", "stores": stores[:12], "fails": fails, "lastBackup": last or None, "updates": apt, "issues": issues[:15]}


def pbs_shown_stores(storages):
    """Proxmox storages that are a datastore on a backup server card: {storage name: card}."""
    out = {}
    for key, st in list(_pbs["st"].items()):
        r = _pbs["last"].get(key) or {}
        names = {s["name"] for s in r.get("stores") or [] if not s.get("error")} if r.get("ok") else set()
        for sto in storages or []:
            if sto["datastore"] in names and ({key.rsplit(":", 1)[0], st.get("ip")} - {"", None}) & set(sto["hosts"]):
                out[sto["name"]] = key
    return out


def pbs_last_backups(storages):
    """Newest backup of each machine, as the backup server itself has it: {id: (time, storage name)}, or None when no
    card covers these storages. Only the exact server, datastore and namespace that Proxmox saves to are used, so a
    machine with the same number on another Proxmox host is never mixed in."""
    out, covered = {}, False
    for key, st in list(_pbs["st"].items()):
        mine = {key.rsplit(":", 1)[0], st.get("ip")} - {"", None}
        for sto in storages or []:
            sn = (st.get("snaps") or {}).get(sto["datastore"])
            if not sn or not mine & set(sto["hosts"]):
                continue
            covered = True
            for gid, at in (sn["guests"].get(sto["ns"]) or {}).items():
                if at > out.get(gid, (0, ""))[0]:
                    out[gid] = (at, sto["name"])
    return out if covered else None


def _pbs_targets():
    return {pbs_key(it): it for g in load_services().get("groups", []) for it in g.get("items", [])
            if it.get("type") == "pbs" and it.get("host")}


def _pbs_one(key, sec):
    host, port = key.rsplit(":", 1)
    try:
        if not sec.get("secret"):
            raise PbsError("setup", "Open the card in Edit and paste a token")
        r = pbs_read({**sec, "host": host, "port": int(port)}, _pbs["st"].setdefault(key, {}))
    except PbsError as exc:
        r = {"ok": False, "kind": "pbs", "why": exc.why, "error": str(exc)}
    except Exception as exc:  # noqa: BLE001 - an unexpected answer must never stop the other cards
        print(f"PBS {key}: {exc!r}", file=sys.stderr, flush=True)
        r = {"ok": False, "kind": "pbs", "why": "api", "error": "The backup server gave an answer the dashboard does not understand"}
    r["at"] = int(time.time())
    return key, r


def pbs_poll():
    targets, secs = _pbs_targets(), pbs_secrets()
    res = {}
    if targets:
        with ThreadPoolExecutor(max_workers=min(4, len(targets))) as pool:
            res = dict(pool.map(lambda k: _pbs_one(k, secs.get(k) or {}), targets))
    for k in list(_pbs["st"]):
        if k not in targets:
            _pbs["st"].pop(k, None)
    _pbs["last"] = res
    with _status_lock:
        _status_cache["data"] = None                  # the page sees the new reading at its next look


def _pbs_loop():
    while True:
        _pbs_wake.clear()
        try:
            pbs_poll()
        except Exception as exc:  # noqa: BLE001
            print(f"PBS poll failed: {exc!r}", file=sys.stderr, flush=True)
        _pbs_wake.wait(PBS_EVERY)


def _ups_loop():
    while True:
        try:
            ups_poll_once()
        except Exception as exc:                            # never let the poller die
            print(f"UPS poll failed: {exc}", file=sys.stderr, flush=True)
        try:
            ph = pihole_poll()
            with _ups_lock:
                _ups["data"].update(ph)
        except Exception as exc:                            # noqa: BLE001
            print(f"Pi-hole poll failed: {exc}", file=sys.stderr, flush=True)
        time.sleep(UPS_POLL)


# ---------------------------------------------------------------- Wake-on-LAN
#
# The power button on a card that is off. The MAC address is found by itself: when the dashboard talks to a
# machine on the same network, Linux notes which network card answered for that IP (/proc/net/arp, readable by
# everyone). The dashboard remembers it in macs.json while the machine is on, so the button works when it is off.

MACS = os.path.join(STATE, "macs.json")
MAC_RE = re.compile(r"^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$", re.I)
_mac_at = [0.0]
_wol_last = {}


def norm_mac(v):
    v = str(v or "").strip()
    if not MAC_RE.match(v):
        return ""
    m = v.replace("-", ":").upper()
    return "" if m in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF") else m


def arp_table():
    """IP -> MAC for neighbours Linux knows right now (complete entries only)."""
    out = {}
    try:
        with open("/proc/net/arp") as f:
            next(f, None)
            for line in f:
                p = line.split()
                if len(p) >= 4 and p[2] != "0x0":
                    mac = norm_mac(p[3])
                    if mac:
                        out[p[0]] = mac
    except OSError:
        pass
    return out


def _ip_of(host):
    try:
        return socket.gethostbyname(host)
    except OSError:
        return ""


def learn_macs(force_hosts=()):
    """Remembers the MAC address of every card's machine that is on right now. Cheap; runs at most every 5 minutes
    (or now for force_hosts, e.g. when the card's dialog opens)."""
    if not force_hosts and time.time() - _mac_at[0] < 300:
        return
    _mac_at[0] = time.time()
    arp = arp_table()
    known = read_json(MACS, {})
    known = known if isinstance(known, dict) else {}
    changed = False
    hosts = {it["host"] for g in load_services().get("groups", []) for it in g.get("items", []) if it.get("host")}
    for host in hosts | set(force_hosts):
        ip = _ip_of(host)
        mac = arp.get(ip)
        if mac and (known.get(host) or {}).get("mac") != mac:
            known[host] = {"mac": mac, "ip": ip, "at": int(time.time())}
            changed = True
        elif mac and time.time() - (known.get(host) or {}).get("at", 0) > 86400:
            known[host]["at"] = int(time.time()); changed = True
    if changed:
        with _file_lock:
            write_json(MACS, dict(list(known.items())[-300:]), 0o600)


def mac_detect(host, port=None):
    """For the card dialog: touch the machine once so Linux learns its MAC, then read it."""
    ip = _ip_of(host)
    if not ip:
        return {"mac": "", "error": "Could not find that host name"}
    if ip not in arp_table():
        for p in ([int(port)] if port else []) + [445, 22, 80, 443, 5000]:
            try:
                socket.create_connection((ip, p), timeout=0.6).close()
                break
            except OSError:
                pass
        time.sleep(0.2)
    learn_macs(force_hosts=(host,))
    k = read_json(MACS, {}).get(host) or {}
    if k.get("mac"):
        return {"mac": k["mac"], "seen": k.get("at")}
    return {"mac": "", "error": "Not found. The machine must be on and on the same network as the dashboard"}


NAS_RE = re.compile(r"synology|\bnas\b|\bds\d{3,4}|qnap|truenas|unraid|xpenology", re.I)


def wol_on(it):
    """A card has a power button when it is switched on, and by itself for a NAS (unless switched off)."""
    if it.get("wol") is False or not it.get("host"):
        return False
    return it.get("wol") is True or it.get("type") == "synology" or bool(
        NAS_RE.search(" ".join(str(it.get(k) or "") for k in ("name", "icon", "desc"))))


def wol_send(host):
    """Sends the magic packet for a card's machine. Returns the MAC used."""
    item = next((it for g in load_services().get("groups", []) for it in g.get("items", [])
                 if it.get("host") == host and wol_on(it)), None)
    if not item:
        raise ValueError("That card has no power button")
    mac = item.get("mac") or (read_json(MACS, {}).get(host) or {}).get("mac") or ""
    if not mac:
        raise ValueError("The MAC address is not known yet. Turn the machine on once by hand, or type it on the card")
    if time.time() - _wol_last.get(host, 0) < 5:
        return mac
    _wol_last[host] = time.time()
    packet = b"\xff" * 6 + bytes.fromhex(mac.replace(":", "")) * 16
    targets = [("255.255.255.255", 9)]
    ip = _ip_of(host)
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", ip or ""):
        targets += [(ip.rsplit(".", 1)[0] + ".255", 9), (ip.rsplit(".", 1)[0] + ".255", 7)]
    sent = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sk:
        sk.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for t in targets:
            try:
                sk.sendto(packet, t); sent += 1
            except OSError:
                pass
    if not sent:
        raise OSError("The wake-up signal could not be sent from the dashboard")
    return mac


def status():
    with _status_lock:
        if _status_cache["data"] and time.time() - _status_cache["at"] < 5:
            return _status_cache["data"]
        targets = sorted({(it["host"], int(it["port"]))
                          for g in load_services().get("groups", []) for it in g.get("items", [])
                          if it.get("host") and it.get("port") and it.get("type") not in ("ups", "synology", "pihole", "pbs")})
        results = {}
        if targets:
            with ThreadPoolExecutor(max_workers=min(32, len(targets))) as pool:
                results = dict(pool.map(tcp_check, targets))
        with _ups_lock:
            ups = {**_ups["data"], **_pbs["last"]}
        data = {"checkedAt": int(time.time() * 1000), "results": results, "ups": ups}
        _status_cache.update(at=time.time(), data=data)
    try:
        learn_macs()
    except Exception:  # noqa: BLE001 - never let this break the status
        pass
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


# ---------------------------------------------------------------- Proxmox host availability (uptime %)
#
# Once a minute the dashboard asks Proxmox if it answers. The dashboard runs on the host itself, so while the host is
# off nothing is recorded at all: a gap is counted as downtime only when the host's own boot time falls inside it
# (it really was off or rebooting). A gap without a new boot is the dashboard restarting and is left out.
# Kept per day for 30 days in uptime.json, with the last outages.

UPTIME_FILE = os.path.join(STATE, "uptime.json")
AVAIL_DAYS = 30
_av_lock = threading.Lock()
_host_back = []            # restarts of the host that have not been told yet: (off, boot)


def _av_day(ts):
    return time.strftime("%Y-%m-%d", time.localtime(ts))


def _av_add(st, ts_from, ts_to, kind):
    """Adds the seconds between two times to 'up' or 'down', split over the days they fall on."""
    t = ts_from
    while t < ts_to:
        lt = time.localtime(t)
        midnight = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday + 1, 0, 0, 0, 0, 0, -1))
        end = min(ts_to, midnight)
        d = st["days"].setdefault(_av_day(t), [0, 0])
        d[0 if kind == "up" else 1] += int(end - t)
        t = end


def _av_outage(st, start, end, why):
    if end - start < 60:
        return
    st["outages"].append({"from": int(start), "to": int(end), "why": why})
    del st["outages"][:-50]


def uptime_tick(now=None, ok=None, boot=None):
    """One sample. ok: Proxmox answered; boot: the host's boot time from Proxmox (None when it did not answer)."""
    now = now or time.time()
    with _av_lock:
        st = read_json(UPTIME_FILE, {})
        st = st if isinstance(st, dict) and isinstance(st.get("days"), dict) else {"days": {}, "outages": [], "since": int(now)}
        st.setdefault("outages", []); st.setdefault("since", int(now))
        last, prev_ok, prev_boot = st.get("last"), st.get("ok", True), st.get("boot")
        if last and now > last:
            gap = now - last
            if boot and prev_boot and boot > prev_boot + 60 and last < boot <= now:   # checked first: a restart can be quick
                off = min(st.pop("downFrom", None) or last, last)
                _av_add(st, last, boot, "down")                  # the host was off or rebooting
                _av_add(st, boot, now, "up")
                _av_outage(st, off, boot, "restart")
                _host_back.append((off, boot))
            elif gap <= 180:
                _av_add(st, last, now, "up" if (prev_ok and ok) else "down")
                if prev_ok and not ok:
                    st["downFrom"] = last
            # any other gap: the dashboard itself was not running; leave it out
        if ok and not prev_ok and st.get("downFrom"):
            _av_outage(st, st.pop("downFrom"), now, "no answer")
        st.update(last=int(now), ok=bool(ok))
        if boot:
            st["boot"] = int(boot)
        cutoff = _av_day(now - AVAIL_DAYS * 86400)
        st["days"] = {d: v for d, v in st["days"].items() if d > cutoff}
        st["outages"] = [o for o in st["outages"] if o["to"] > now - AVAIL_DAYS * 86400]
        write_json(UPTIME_FILE, st, 0o600)
        return st


def uptime_view():
    st = read_json(UPTIME_FILE, {})
    if not isinstance(st, dict) or not st.get("days"):
        return None
    up = sum(v[0] for v in st["days"].values()); down = sum(v[1] for v in st["days"].values())
    if up + down < 3600:                                  # less than an hour measured: too early to say
        return {"pct": None, "since": st.get("since")}
    outs = st.get("outages") or []
    return {"pct": round(up / (up + down) * 100, 3), "days": min(AVAIL_DAYS, max(1, round((time.time() - st.get("since", time.time())) / 86400))),
            "since": st.get("since"), "down": down, "outages": len(outs),
            "longest": max((o["to"] - o["from"] for o in outs), default=0), "lastOutage": outs[-1] if outs else None}


def _uptime_loop():
    time.sleep(30)
    while True:
        try:
            cfg = load_config()
            if pve_ready(cfg):
                with _px_lock:
                    read_at = _px["at"]
                    data = _px["data"] if time.time() - read_at < 90 and not _px["error"] else None
                ok, boot = True, None
                if data is None:
                    try:
                        data = pve_collect(cfg)
                        read_at = time.time()
                        with _px_lock:
                            _px.update(at=read_at, data=data, error=None)
                    except PveError:
                        ok = False
                if ok and data and data.get("node", {}).get("uptime"):
                    boot = read_at - int(data["node"]["uptime"])   # counted from when it was read
                uptime_tick(ok=ok, boot=boot)
                while _host_back:
                    off, back = _host_back.pop(0)
                    tell("proxmox", "🔁 The Proxmox host has restarted", f"It was off for about {_mins(back - off)}.", 3, ["repeat"], at=off,
                         push=not ntfy_cfg(cfg)["mute"]["host"] and not (_nt["host"].get("host") or {}).get("sent"))
        except Exception as exc:  # noqa: BLE001 - never let this loop die
            print(f"uptime: {exc}", file=sys.stderr, flush=True)
        time.sleep(60)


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
           "repo": update_repo(cfg), "checking": _checking["busy"], "checkedAt": int(_checking["at"] * 1000)}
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
    on_pbs = pbs_last_backups(bk.get("pbs")) if "backups" in out else None
    if "backups" in out and out.get("storage"):
        shown = pbs_shown_stores(bk.get("pbs"))        # the same space is already on the backup server's card
        for sto in out["storage"]:
            if sto["name"] in shown:
                sto["pbsCard"] = shown[sto["name"]]
    if on_pbs is not None:
        out["backups"]["all"] = True         # also knows backups older than the last runs in Proxmox's log
    av = uptime_view()
    if av:
        out["avail"] = av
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
            pr = g["pending"] or {}
            if g["type"] == "qemu" and g["status"] == "running" and pr.get("up") is not None and pr.get("at"):
                own = int(pr["up"] + time.time() - pr["at"])  # the system's own uptime, counted on from the last check
                if 0 < own < (g.get("uptime") or 0):
                    g["uptime"] = own
            if "backups" in out:
                g["backup"] = clone_json(bk["guests"].get(str(g["id"]), {}))
                at, where = (on_pbs or {}).get(str(g["id"]), (0, ""))
                if at > (g["backup"].get("last") or 0):
                    g["backup"].update(last=at, storage=where)
            ra = (e or {}).get("reboot_at")
            # the guest has rebooted when its uptime is shorter than the time since the flag was set
            g["rebootNeeded"] = bool(ra) and not (g["status"] == "running" and 0 < (g.get("uptime") or 0) < time.time() - ra)
            if not g["ips"] and e:
                g["ips"] = [e["ip"]]
            for key, st in list(_pbs["st"].items()):       # the machine a backup server card runs on
                if {key.rsplit(":", 1)[0], st.get("ip")} & set(g["ips"]):
                    out.setdefault("pbsGuest", {})[key] = g["id"]
            if e and g["status"] == "running":
                g["plex"] = plex_view(str(g["id"]), e)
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
    pbs = []                                 # which backup server storages Proxmox saves to
    try:
        for s in pve_get(cfg, "/storage?type=pbs") or []:
            if s.get("server") and s.get("datastore") and not s.get("disable"):
                pbs.append({"name": str(s.get("storage")), "datastore": str(s["datastore"]), "ns": str(s.get("namespace") or ""),
                            "hosts": [h for h in (str(s["server"]), _ip_of(str(s["server"]))) if h]})
    except PveError:
        pass                                 # the token may not read it: the task logs are used alone
    return {"at": int(time.time()), "runs": len(tasks), "since": int(tasks[0]["endtime"]) if tasks else None,
            "guests": guests, "pbs": pbs}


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
INFO_EVERY = {"storage": 60, "disks": 600, "apt": 600}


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
        out = {"n": len(pk), "pk": pk[:40],
               "kernel": any(re.match(r"(proxmox|pve)-kernel", x) for x in pk),
               "pve": any(x.startswith(("pve-", "proxmox-", "qemu-server", "lxc-pve")) for x in pk)}
        # Is a newer kernel installed than the one running? Then the host needs a reboot to use it.
        try:
            st = pve_get(cfg, f"/nodes/{node}/status")
            run = str((st.get("current-kernel") or {}).get("release") or "")
            if not run:
                m = re.search(r"(\d+\.\d+\.\d+-\d+-pve)", str(st.get("kversion", "")))
                run = m.group(1) if m else ""
            vers = pve_get(cfg, f"/nodes/{node}/apt/versions", timeout=20) or []
            inst = []
            for v in vers:
                m = re.fullmatch(r"(?:proxmox|pve)-kernel-(\d+\.\d+\.\d+-\d+-pve)(?:-signed)?", str(v.get("Package", "")))
                if m and str(v.get("CurrentState", "Installed")) == "Installed":
                    inst.append(m.group(1))
            key = lambda k: [int(x) for x in re.findall(r"\d+", k)]
            if run and inst:
                newest = max(inst, key=key)
                out["kernelRun"], out["kernelNew"] = run, newest
                out["reboot"] = key(newest) > key(run)
        except PveError:
            pass
        return out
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
GUEST_SCRIPT_V = 10  # newest version of the update script in guest.sh
PENDING = os.path.join(STATE, "pending.json")
CHECK_EVERY = 3600          # full check (fresh package lists) every hour
QUICK_EVERY = 600           # quick recount on machines that have updates waiting (script v8+)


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
    _own_work[str(int(guest_id))] = time.time() + OWN_CALM     # our own restart is not a fault
    with _px_lock:
        name = next((g["name"] for g in (_px["data"] or {}).get("guests", []) if g["id"] == int(guest_id)), None) or e.get("name") or guest_id
        _px["at"] = 0
    hist_add("update", f"🔁 {name} restarted from the dashboard")
    threading.Thread(target=_after_reboot, args=(str(int(guest_id)),), daemon=True).start()


def _after_reboot(gid):
    """A VM that reboots from inside keeps its Proxmox uptime, so ask the machine itself once it is back."""
    time.sleep(45)
    for _ in range(18):                                 # up to about 6 minutes
        try:
            check_pending(only={gid})
        except Exception:  # noqa: BLE001
            pass
        if not ((load_config().get("guests") or {}).get(gid) or {}).get("reboot_at"):
            with _px_lock:
                _px["at"] = 0
            return
        time.sleep(20)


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


UPDATE_TRUST = "/etc/homelab-dashboard/update-repo"   # root-owned, written by setup.sh / self_update.py


def update_repo(cfg=None):
    """The GitHub repo code is installed from. The root-owned file wins over config.json."""
    try:
        with open(UPDATE_TRUST, encoding="utf-8") as fh:
            val = fh.read().strip()
        return val if re.fullmatch(r"[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+", val) else ""
    except OSError:
        return (cfg if cfg is not None else load_config()).get("github_repo") or ""


def guest_script(local_ip):
    with open(os.path.join(APP_DIR, "guest.sh"), encoding="utf-8") as fh:
        script = fh.read()
    with open(KEY + ".pub", encoding="utf-8") as fh:
        pub = fh.read().strip()
    repo = update_repo()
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


def _check_one(item, quick=False):
    gid, e = item
    try:
        cmd = "count" if quick and int(e.get("v", 1)) >= 8 else "check"
        p = subprocess.run(guest_cmd(gid, e["ip"], cmd), capture_output=True, text=True, timeout=180)
    except (subprocess.TimeoutExpired, OSError):
        return gid, None
    m = re.search(r"@@PENDING (\d+) (\d+)", p.stdout)
    if not m:
        return gid, None
    r = {"n": int(m.group(1)), "s": int(m.group(2)), "reboot": "@@REBOOT" in p.stdout, "at": int(time.time())}
    u = re.search(r"@@UPTIME (\d+)", p.stdout)
    if u:  # script v10+: the machine's own uptime (a VM that rebooted from inside keeps its Proxmox uptime)
        r["up"] = int(u.group(1))
    a = re.search(r"@@AUTOREMOVE (\d+)([^\n]*)", p.stdout)
    if a:  # script v5+: packages "apt autoremove" would remove
        r["ar"] = int(a.group(1))
        r["arPk"] = [x for x in a.group(2).split() if re.fullmatch(r"[A-Za-z0-9.+:~_-]{1,100}", x)][:40]
    return gid, r


def check_pending(only=None, quick=False):
    """Asks guests (script v4+) how many updates are waiting. Read-only on the guests.
    quick: only recount from the lists already on the machine (script v8+), no download."""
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
            found = dict(pool.map(lambda it: _check_one(it, quick), guests.items()))
        with _file_lock:
            pend = read_json(PENDING, {})
            for gid, r in found.items():
                if r:
                    pend[gid] = r
            write_json(PENDING, pend, 0o644)
        needs = [int(g) for g, r in found.items() if r and r["reboot"]]
        ok = [int(g) for g, r in found.items() if r and not r["reboot"]]
        if needs or ok:
            mark_reboot(needs, ok)                     # a machine that no longer needs it loses the reboot notice
    finally:
        with _px_lock:
            _checking.update(busy=False, at=time.time())
            _px["at"] = 0


# ---------------------------------------------------------------- Plex Media Server
# The guest script asks Plex on its own machine, so no Plex token is ever stored in or sent to the dashboard.
# The "is anyone watching" lock is enforced by the guest script itself; what is shown here is a courtesy.

PLEX_MIN_V = 6
PLEX_EVERY = 30      # seconds between looks, and only while somebody has the dashboard open
_plex = {}           # guest id -> {"at", "busy", "data"}; data is None when the machine has no Plex
_plex_lock = threading.Lock()


def _num(v):
    try:
        return max(0, int(v))
    except (TypeError, ValueError):
        return 0


def plex_now(xml):
    """What is playing, from Plex's /status/sessions. Only the fields below are kept."""
    if not xml or "<!DOCTYPE" in xml or "<!ENTITY" in xml:
        return []
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return []
    out = []
    for el in list(root)[:20]:
        title, show = el.get("title") or "?", el.get("grandparentTitle")
        if el.get("type") == "episode" and show:
            s, n = el.get("parentIndex"), el.get("index")
            code = f"S{_num(s):02d}E{_num(n):02d} · " if s and n else ""
            title = f"{show} · {code}{title}"
        elif show:
            title = f"{show} · {title}"
        elif el.get("year"):
            title = f"{title} ({el.get('year')})"
        user, player, tc = el.find("User"), el.find("Player"), el.find("TranscodeSession")
        dur, off = _num(el.get("duration")), _num(el.get("viewOffset"))
        how = "direct"
        if tc is not None and "transcode" in (tc.get("videoDecision"), tc.get("audioDecision")):
            how = "transcoding"
            if tc.get("videoDecision") == "transcode" and (tc.get("transcodeHwEncoding") or tc.get("transcodeHwFullPipeline") == "1"):
                how = "transcoding (hw)"
        out.append({"title": title[:200], "user": ((user.get("title") if user is not None else "") or "")[:80],
                    "player": ((player.get("title") or player.get("product") if player is not None else "") or "")[:80],
                    "state": (player.get("state") if player is not None else "") or "playing", "how": how,
                    "pct": round(min(100, off / dur * 100), 1) if dur else None,
                    "left": max(0, (dur - off) // 1000) if dur else None})
    return out


def plex_parse(out):
    """None = no Plex on the machine. Raises ValueError when the answer makes no sense."""
    m = re.search(r"^@@PLEX (.*)$", out, re.M)
    if not m:
        raise ValueError("unexpected answer")
    if m.group(1).strip() == "none":
        return None
    f = dict(x.split("=", 1) for x in m.group(1).split() if "=" in x)
    n = f.get("streams", "?")
    x = re.search(r"^@@PLEXNOW (.*)$", out, re.M)
    return {"installed": f.get("installed", "")[:60], "latest": f.get("candidate", "")[:60], "newer": f.get("newer") == "1",
            "source": f.get("source", "missing"), "held": f.get("held") == "1", "running": f.get("running") == "1",
            "streams": int(n) if n.isdigit() else None, "now": plex_now(x.group(1)) if x else []}


def plex_read(gid, e):
    """Asks the machine right now (read-only) and remembers the answer."""
    try:
        p = subprocess.run(guest_cmd(gid, e["ip"], "plex"), capture_output=True, text=True, timeout=60, errors="replace")
        data = plex_parse(p.stdout)
    except (subprocess.TimeoutExpired, OSError, ValueError):
        with _plex_lock:
            old = _plex.get(gid) or {}
            d = dict(old["data"], streams=None, now=[], stale=True) if old.get("data") else None
            # unknown is never shown as "nobody is watching"
            _plex[gid] = {"at": time.time(), "busy": False, "data": d, "failed": True}
        raise ValueError(f"{e['ip']} did not answer about Plex") from None
    with _plex_lock:
        _plex[gid] = {"at": time.time(), "busy": False, "data": data}
    return data


def _plex_bg(gid, e):
    try:
        plex_read(gid, e)
    except Exception:  # noqa: BLE001
        with _plex_lock:
            _plex.setdefault(gid, {"at": time.time(), "data": None})["busy"] = False


def plex_view(gid, e):
    """The last known answer. Starts a fresh look in the background when it is old."""
    if int(e.get("v", 1)) < PLEX_MIN_V:
        return None
    with _plex_lock:
        c = _plex.setdefault(gid, {"at": 0.0, "busy": False, "data": None})
        # machines without Plex are only asked once in a while
        every = PLEX_EVERY if c["data"] or c.get("failed") else 1800
        if not c["busy"] and time.time() - c["at"] > every:
            c["busy"] = True
            threading.Thread(target=_plex_bg, args=(gid, e), daemon=True).start()
        return dict(c["data"], at=int(c["at"] * 1000)) if c["data"] else None


def hide_viewers(px):
    """Visitors who are not logged in see how many are watching, but not who or what."""
    for g in px.get("guests") or []:
        if g.get("plex"):
            g["plex"]["now"] = []
    return px


def _plex_guest(guest_id):
    gid = str(int(guest_id))
    e = (load_config().get("guests") or {}).get(gid)
    if not e:
        raise ValueError("This machine is not set up from the dashboard")
    if int(e.get("v", 1)) < PLEX_MIN_V:
        raise ValueError("Update the machine's update script first (↻ Update script)")
    return gid, e


def plex_check(guest_id, full=False):
    """A fresh look for the Plex window. full = also refresh the package lists first."""
    gid, e = _plex_guest(guest_id)
    if full:
        _, r = _check_one((gid, e))
        if not r:
            raise ValueError("Could not check for a new version. The machine may be busy with apt - try again in a minute.")
        with _file_lock:
            pend = read_json(PENDING, {})
            pend[gid] = r
            write_json(PENDING, pend, 0o644)
    data = plex_read(gid, e)
    with _px_lock:
        _px["at"] = 0
    return dict(data, at=int(time.time() * 1000)) if data else None


def plex_busy_text(n):
    if n is None:
        return "Plex does not say whether anyone is watching, so the update stays locked"
    return f"{n} {'person is' if n == 1 else 'people are'} watching right now, so the update is locked"


def plex_lock_reason(guest_id):
    """Asks the machine right before an ordinary update. Text = people are watching, so leave the whole machine alone.
    If Plex does not answer, the update goes on and the guest script keeps the Plex package itself out of it."""
    gid = str(int(guest_id))
    e = (load_config().get("guests") or {}).get(gid)
    if not e or int(e.get("v", 1)) < PLEX_MIN_V:
        return None
    try:
        d = plex_read(gid, e)
    except ValueError:
        return None
    return plex_busy_text(d["streams"]).split(", so ")[0] if d and d["streams"] else None


def start_plex_update(guest_id):
    gid, e = _plex_guest(guest_id)
    d = plex_read(gid, e)
    if not d:
        raise ValueError("Plex Media Server is not installed on this machine")
    if d["streams"] != 0:
        raise ValueError(plex_busy_text(d["streams"]))
    plan = [{"id": int(gid), "name": "Plex Media Server", "ip": e["ip"], "cmd": "plexupdate"}]
    ok, err = _start_job(plan, "plex")
    if not ok:
        raise ValueError(err)


def plex_fix_source(guest_id):
    """Points apt on the machine at Plex's current official repository."""
    gid, e = _plex_guest(guest_id)
    with _job_lock:
        if _job["running"]:
            raise ValueError("An update is running. Try again when it is done.")
    try:
        p = subprocess.run(guest_cmd(gid, e["ip"], "plexrepo"), capture_output=True, text=True, timeout=240)
    except subprocess.TimeoutExpired:
        raise ValueError(f"{e['ip']} did not finish in time") from None
    if "@@BUSY" in p.stdout:
        raise ValueError("The machine is busy with apt right now. Try again in a minute.")
    if "@@PLEXSOURCE ok" not in p.stdout:
        msg = (p.stdout or p.stderr).strip().splitlines()
        raise ValueError(" · ".join(msg[-3:]) if msg else "unknown error")
    return plex_check(gid, full=True)


def _check_loop():
    time.sleep(120)
    last_full = 0.0
    while True:
        try:
            if time.time() - last_full >= CHECK_EVERY:
                check_pending()
                last_full = time.time()
            else:
                # Quick look at machines that still have updates waiting (updated by hand over SSH?)
                pend = read_json(PENDING, {})
                cfg_g = load_config().get("guests") or {}
                waiting = {gid for gid, r in pend.items() if isinstance(r, dict) and (r.get("n") or r.get("reboot"))
                           and int((cfg_g.get(gid) or {}).get("v", 1)) >= 8}
                with _px_lock:
                    vms = {str(g["id"]) for g in (_px["data"] or {}).get("guests", []) if g.get("type") == "qemu"}
                waiting |= {gid for gid in vms if int((cfg_g.get(gid) or {}).get("v", 1)) >= 10}
                if waiting:
                    check_pending(only=waiting, quick=True)
        except Exception:  # noqa: BLE001
            pass
        time.sleep(QUICK_EVERY)


def forget_guest_files(gid):
    with _plex_lock:
        _plex.pop(str(gid), None)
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
        "started": None, "ended": None, "summary": None, "error": None, "kind": "apt"}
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
    return _start_job(plan)


def _start_job(plan, kind="apt"):
    with _job_lock:
        if _job["running"]:
            return False, "An update is already running"
        _job.update(id=_job["id"] + 1, running=True, lines=[], order=[], started=int(time.time() * 1000),
                    ended=None, summary=None, error=None, kind=kind,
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
            first = self.total is None      # machines with Plex download first and install afterwards: two summaries
            self.total = int(m.group(1)) + int(m.group(2))
            if not first and self.total:
                self.pct = max(self.pct, 55)
            elif self.total == 0:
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


def _hist_job(res, plex_job):
    good = [g for g in res if g.get("state") == "ok" and (g.get("upgraded") or plex_job)]
    size = lambda g: g.get("plexVer", "") if plex_job else f"{g['upgraded']} package{'' if g['upgraded'] == 1 else 's'}"
    if len(good) == 1:
        hist_add("update", f"⬆️ {good[0]['name']} updated", size(good[0]))
    elif good:
        hist_add("update", f"⬆️ {len(good)} machines updated", ", ".join(f"{g['name']} ({size(g)})" for g in good))
    for g in res:
        if g.get("state") == "failed":
            hist_add("problem", f"⚠️ {g['name']} was not updated", g.get("reason") or "")


def _run_update(plan):
    done = {"ok": 0, "failed": 0, "skipped": 0, "upgraded": 0, "reboot": []}
    try:
        for p in plan:
            if p.get("skip"):
                _set_guest(p["id"], state="skipped", reason=p["skip"], pct=100)
                done["skipped"] += 1
                continue
            # An ordinary update goes on while people watch Plex: the guest script keeps the Plex package itself at its
            # version and lets no service restart (script v9). Only machines with an older script are left alone.
            e_v = int(((load_config().get("guests") or {}).get(str(p["id"])) or {}).get("v", 1))
            locked = plex_lock_reason(p["id"]) if p.get("cmd", "run") == "run" and e_v < 9 else None
            if locked:
                _job_line(f"━━━ {p['name']} ({p['ip']}) ━━━")
                _job_line(f"Skipped: {locked} (Plex)")
                _set_guest(p["id"], state="skipped", reason=f"locked: {locked}", plexLocked=locked, pct=100)
                done["skipped"] += 1
                continue
            started = int(time.time() * 1000)
            prog = AptProgress()
            _set_guest(p["id"], state="running", ip=p["ip"], started=started, phase=prog.phase, pct=prog.pct, pkg="")
            _job_line(f"━━━ {p['name']} ({p['ip']}) ━━━")
            reboot, busy, watching, down, extra = False, False, None, False, {}
            try:
                proc = subprocess.Popen(guest_cmd(p["id"], p["ip"], p.get("cmd", "run")), stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, text=True, bufsize=1, errors="replace")
                for raw in proc.stdout:
                    line = raw.rstrip("\n")
                    if line.strip() == "@@REBOOT":
                        reboot = True
                        continue
                    if line.strip() == "@@BUSY":
                        busy = True
                        continue
                    if (m := re.match(r"@@PLEX(BUSY|HELD|VER|START|DOWN)\b ?(\S*)$", line.strip())):
                        what, val = m.groups()
                        streams = int(val) if val.isdigit() else None
                        if what == "BUSY":
                            watching = plex_busy_text(streams)
                        elif what == "HELD":
                            extra["plexHeld"] = plex_busy_text(streams).split(", so ")[0]
                            _job_line("Plex is in use: it keeps its version this time, everything else is updated")
                        elif what == "VER":
                            extra["plexVer"] = val[:60]
                        elif what == "DOWN":
                            down = True
                        else:
                            _set_guest(p["id"], phase="waiting for Plex to come back", pct=99, pkg="")
                        continue
                    if prog.feed(line):
                        _set_guest(p["id"], phase=prog.phase, pct=prog.pct, pkg=prog.pkg, total=prog.total)
                    _job_line(line)
                rc = proc.wait()
                reason = None
                if busy:
                    rc, reason = 1, "the machine is already running an update"
                elif watching:
                    rc, reason = 1, watching
                elif down:
                    rc, reason = 1, "Plex was updated but has not answered for 2 minutes - check it"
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
                       pkgs=prog.pkgs, ended=int(time.time() * 1000), **extra)
            done["ok" if ok else "failed"] += 1
            done["upgraded"] += upgraded if ok else 0
            if reboot:
                done["reboot"].append(p["name"])
        with _job_lock:
            _job["summary"] = done
            ok_ids = [g["id"] for g in _job["guests"].values() if g.get("state") == "ok"]
            reboot_ids = [g["id"] for g in _job["guests"].values() if g.get("state") == "ok" and g.get("reboot")]
            plex_job = _job["kind"] == "plex"
            res = [dict(g) for g in _job["guests"].values()]
        _hist_job(res, plex_job)
        with _plex_lock:
            for p in plan:      # look again at once: the version has changed
                if str(p["id"]) in _plex:
                    _plex[str(p["id"])]["at"] = 0.0
        if not plex_job:
            mark_reboot(reboot_ids, ok_ids)
        with _file_lock:
            pend = read_json(PENDING, {})
            for gid in [] if plex_job else ok_ids:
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
                "summary": _job["summary"], "error": _job["error"], "kind": _job["kind"],
                "guests": [_job["guests"][k] for k in _job["order"]],
                "total": len(_job["lines"]), "lines": _job["lines"][since:] if since >= 0 else []}


# ---------------------------------------------------------------- versions

_gh = {"at": 0.0, "latest": None, "pre": False, "error": None, "busy": False}
_gh_lock = threading.Lock()


def pick_release(releases, test_channel):
    """The newest release to offer. Pre-releases only count on the test channel (off unless the
    maintainer turned it on with: server.py --test-channel on)."""
    best = None
    for rel in releases if isinstance(releases, list) else []:
        tag = rel.get("tag_name") if isinstance(rel, dict) else None
        if not tag or rel.get("draft") or not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
            continue
        if rel.get("prerelease") and not test_channel:
            continue
        if best is None or vtuple(tag) > vtuple(best["tag_name"]):
            best = rel
    return best


def _fetch_latest(repo, test_channel=False):
    try:
        hdrs = {"User-Agent": "homelab-dashboard", "Accept": "application/vnd.github+json"}
        if test_channel:
            req = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases?per_page=30", headers=hdrs)
            with urllib.request.urlopen(req, timeout=10) as r:
                rel = pick_release(json.load(r), True)
            if not rel:
                raise RuntimeError("404 no releases")
            tag, pre = rel["tag_name"], bool(rel.get("prerelease"))
        else:
            req = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases/latest", headers=hdrs)
            with urllib.request.urlopen(req, timeout=10) as r:
                tag, pre = json.load(r).get("tag_name"), False
        with _gh_lock:
            _gh.update(latest=tag, pre=pre, error=None)
    except Exception as exc:  # noqa: BLE001
        with _gh_lock:
            _gh["error"] = "No releases found on GitHub yet" if "404" in str(exc) else str(exc)
    finally:
        with _gh_lock:
            _gh.update(at=time.time(), busy=False)


_notes = {"at": 0.0, "key": "", "list": [], "error": None, "failed": 0.0}
_notes_lock = threading.Lock()


def release_notes(frm, to):
    """Release notes from GitHub for the versions after frm up to and including to (newest first).
    Public information, cached for an hour. Pre-releases only count on the test channel."""
    cfg = load_config()
    repo, test = update_repo(cfg), bool(cfg.get("test_channel"))
    if not repo:
        return {"releases": [], "error": "GitHub updates are off"}
    key = f"{repo}|{test}"
    with _gh_lock:
        known = max(vtuple(_gh["latest"]), vtuple(version()))
    want = min(vtuple(to or version()), known)       # never ask GitHub about versions nobody has heard of
    with _notes_lock:
        if not _notes["list"] and _notes["key"] == key and time.time() - _notes["failed"] < 120:
            return {"releases": [], "error": "Could not reach GitHub"}      # just tried: wait a little
        age = time.time() - _notes["at"]
        fresh = _notes["key"] == key and age < 3600 and _notes["list"]
        if fresh and age > 60 and time.time() - _notes["failed"] > 120 and want > max(vtuple(r["tag"]) for r in _notes["list"]):
            fresh = False                            # a newer release than the cached list knows: ask GitHub again
        rels = list(_notes["list"]) if fresh else None
    if rels is None:
        try:
            req = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases?per_page=30",
                                         headers={"User-Agent": "homelab-dashboard", "Accept": "application/vnd.github+json"})
            with urllib.request.urlopen(req, timeout=10) as r:
                raw = json.load(r)
            rels = [{"tag": x["tag_name"], "name": str(x.get("name") or x["tag_name"])[:120],
                     "body": str(x.get("body") or "")[:8000], "date": str(x.get("published_at") or "")[:10],
                     "pre": bool(x.get("prerelease"))}
                    for x in (raw if isinstance(raw, list) else [])
                    if isinstance(x, dict) and not x.get("draft") and re.fullmatch(r"v\d+\.\d+\.\d+", str(x.get("tag_name") or ""))
                    and (test or not x.get("prerelease"))]
            with _notes_lock:
                _notes.update(at=time.time(), key=key, list=rels, error=None)
        except Exception:  # noqa: BLE001 - keep what we had, if anything
            with _notes_lock:
                rels = list(_notes["list"]) if _notes["key"] == key else []
                _notes.update(key=key, list=rels, failed=time.time())
                if rels:
                    _notes["at"] = time.time() - 3480          # keep the old list, try again in 2 minutes
            if not rels:
                return {"releases": [], "error": "Could not reach GitHub"}
    lo, hi = vtuple(frm or "0.0.0"), vtuple(to or version())
    out = [r for r in rels if lo < vtuple(r["tag"]) <= hi]
    out.sort(key=lambda r: vtuple(r["tag"]), reverse=True)
    return {"releases": out[:10], "repo": repo}


def version_info(force=False, authed=True):
    """force = "check now". GitHub allows 60 questions an hour, so there is a shortest time between them,
    longer for visitors who are not logged in."""
    cfg = load_config()
    repo = update_repo(cfg)
    with _gh_lock:
        if repo and not _gh["busy"] and time.time() - _gh["at"] > ((15 if authed else 900) if force else 3600):
            _gh["busy"] = True
            threading.Thread(target=_fetch_latest, args=(repo, bool(cfg.get("test_channel"))), daemon=True).start()
        latest, err, pre = _gh["latest"], _gh["error"], _gh["pre"]
    cur = version()
    return {"current": cur, "latest": latest, "newer": bool(latest and vtuple(latest) > vtuple(cur)),
            "repo": repo, "autoUpdate": bool(cfg.get("auto_update", True)), "checkError": err,
            "testChannel": bool(cfg.get("test_channel")), "latestPre": bool(pre),
            "selfUpdate": read_json(UPDATE_STATUS, None), "requested": os.path.exists(UPDATE_REQ)}


# ---------------------------------------------------------------- phone notifications (ntfy)
#
# Short messages ("Plex is down", "UPS on battery") to an ntfy topic, read by the ntfy app on the phone.
# Off until it is set up in Page settings. The topic name is the secret: a long random name kept in
# config.json and shown only to the logged-in owner. Messages never contain passwords or keys.
# A message that cannot be sent (no internet during a power cut) waits and goes out later, with the time
# it happened. Nothing is ever received from ntfy: the dashboard only sends.

NTFY_DEFAULT = "https://ntfy.sh"
NOTIFY_EVERY = 30          # seconds between looks
DOWN_AFTER = 120           # something must be down this long before a message goes out
SUMMARY_AT = 10 * 60       # the daily "updates waiting" message, minutes after midnight (10:00)
NOTIFY_STATE = os.path.join(STATE, "notify.json")
NOTIFY_EVENTS = ("services", "ups", "proxmox", "updates")
TOPIC_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
HM_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
TZ_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_+\-/]{0,60}$")
ORIGIN_RE = re.compile(r"^https?://[A-Za-z0-9.\-\[\]:]{1,260}$")
MUTE_SVC_RE = re.compile(r"[A-Za-z0-9.\-]{1,253}:\d{1,5}")
_nt = {"queue": [], "svc": {}, "ups": {}, "guests": {}, "host": {}, "syno": {}, "synona": {}, "pbs": {}, "pbsna": {},
       "error": None, "sentAt": 0, "lastTitle": ""}
_nt_lock = threading.Lock()


def ntfy_cfg(cfg=None):
    cfg = cfg if cfg is not None else load_config()
    n = cfg.get("ntfy") if isinstance(cfg.get("ntfy"), dict) else {}
    ev = n.get("events") if isinstance(n.get("events"), dict) else {}
    return {"on": bool(n.get("on")), "server": n.get("server") or NTFY_DEFAULT, "topic": n.get("topic") or "",
            "events": {k: bool(ev.get(k, True)) for k in NOTIFY_EVENTS},
            "quiet": bool(n.get("quiet")), "qFrom": n.get("qFrom") or "22:00", "qTo": n.get("qTo") or "07:00",
            "tz": n.get("tz") or "", "click": n.get("click") or "", "mute": _mute_clean(n.get("mute")),
            "pause": _pause_clean(n.get("pause"))}


PAUSE_MAX = 2 * 1440       # minutes: a pause always ends by itself
PAUSE_LET = ("ups", "security")                      # a power cut and wrong login codes always come through


def _pause_clean(p):
    """{"from": .., "until": ..} while messages are paused, and until what is still down has been told; else None."""
    if not isinstance(p, dict) or not all(isinstance(p.get(k), int) for k in ("from", "until")):
        return None
    return {"from": p["from"], "until": min(p["until"], p["from"] + PAUSE_MAX * 60)}


def paused(n, now=None):
    return bool(n.get("pause")) and (now or time.time()) < n["pause"]["until"]


def _mute_clean(m):
    """Cards and machines the owner does not want messages about."""
    m = m if isinstance(m, dict) else {}
    lst = lambda k, rx: sorted({str(x) for x in (m.get(k) or []) if isinstance(x, (str, int)) and rx.fullmatch(str(x))})[:500]
    return {"svc": lst("svc", MUTE_SVC_RE), "guests": lst("guests", re.compile(r"\d{1,9}")),
            "ups": lst("ups", MUTE_SVC_RE), "syno": lst("syno", MUTE_SVC_RE), "pbs": lst("pbs", MUTE_SVC_RE), "host": bool(m.get("host"))}


def new_topic():
    return "homelab-" + "".join(secrets.choice("abcdefghijkmnpqrstuvwxyz23456789") for _ in range(24))


def _now_local(n, ts=None):
    """The owner's local time (the browser's time zone, saved with the settings)."""
    ts = time.time() if ts is None else ts
    try:
        from zoneinfo import ZoneInfo
        if n.get("tz"):
            import datetime
            d = datetime.datetime.fromtimestamp(ts, ZoneInfo(n["tz"]))
            return d.hour * 60 + d.minute, d.strftime("%H:%M"), d.strftime("%Y-%m-%d")
    except Exception:  # noqa: BLE001 - unknown zone or no tzdata: fall back to the container's clock
        pass
    t = time.localtime(ts)
    return t.tm_hour * 60 + t.tm_min, time.strftime("%H:%M", t), time.strftime("%Y-%m-%d", t)


def _hm(s):
    m = HM_RE.match(s or "")
    return int(m.group(1)) * 60 + int(m.group(2)) if m else 0


def is_quiet(n, ts=None):
    if not n["quiet"]:
        return False
    m, f, t = _now_local(n, ts)[0], _hm(n["qFrom"]), _hm(n["qTo"])
    if f == t:
        return False
    return f <= m < t if f < t else (m >= f or m < t)


class NtfyRejected(OSError):
    """ntfy read this one message and said no: sending the same again will not help."""


def ntfy_send(n, msg):
    """One message to ntfy (JSON publishing, so any letters work). Raises OSError when it can't be sent."""
    body = {"topic": n["topic"], "title": msg["title"][:120], "message": msg["body"][:1000],
            "priority": msg["prio"]}                # no tags: ntfy would put the same symbol in front once more
    if n.get("click"):
        body["click"] = n["click"]
    req = urllib.request.Request(n["server"].rstrip("/"), data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "MorphyDK-Homelab-Dashboard"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            r.read(2000)
    except urllib.error.HTTPError as exc:
        raise (NtfyRejected if exc.code in (400, 413, 422) else OSError)(f"ntfy answered {exc.code}") from None
    except (urllib.error.URLError, ValueError, ssl.SSLError) as exc:
        raise OSError(str(getattr(exc, "reason", "") or exc)) from None


# ---- History: what has happened, also when messages are off or a card is muted
#
# The same looks that make the phone messages write one line here each. 30 days, only for the owner.

HISTORY = os.path.join(STATE, "history.json")
HIST_DAYS, HIST_MAX = 30, 1000
_hist_lock = threading.Lock()


def _hist_read():
    try:
        return read_json(HISTORY, {})
    except (OSError, ValueError):
        return {}                                    # damaged: start a new one


def _hist_clean(st, now=None):
    now = now or time.time()
    evs = st.get("events") if isinstance(st, dict) and isinstance(st.get("events"), list) else []
    evs = [e for e in evs if isinstance(e, dict) and isinstance(e.get("t"), int) and isinstance(e.get("id"), int)
           and isinstance(e.get("title"), str) and now - HIST_DAYS * 86400 < e["t"] < now + 86400]
    return sorted(evs, key=lambda e: (e["t"], e["id"]))[-HIST_MAX:]


def hist_add(cat, title, note="", at=None):
    """One line. cat is "problem", "update" or "other"; at is when it really happened (default now)."""
    now = time.time()
    try:
        with _hist_lock:
            evs = _hist_clean(_hist_read(), now)
            top = max((e["id"] for e in evs), default=0)
            evs.append({"id": max(int(now * 1000), top + 1), "t": int(at or now), "c": cat, "title": title[:200], "note": note[:1500]})
            write_json(HISTORY, {"events": _hist_clean({"events": evs}, now)}, 0o600)
            _hist_top[0] = None
    except OSError as exc:                           # a full disk must never stop the messages
        print(f"history: {exc}", file=sys.stderr, flush=True)


_hist_top = [None]


def hist_view():
    return list(reversed(_hist_clean(_hist_read())))


def hist_top():
    """The newest line's number: lets the page show a dot when something new has happened."""
    with _hist_lock:
        if _hist_top[0] is None:
            _hist_top[0] = max((e["id"] for e in _hist_clean(_hist_read())), default=0)
        return _hist_top[0]


def tell(kind, title, body, prio=3, tags=(), urgent=False, push=True, cat="problem", note=None, at=None):
    """Something happened: always a line in the history, and a message to the phone unless push is False."""
    hist_add(cat, title, body if note is None else note, at)
    if push:
        notify(kind, title, body, prio, tags, urgent)


# ---- One fault, one message: is there already a reason why something at this address is down?

BOOT_CALM = 8 * 60         # after the host has started: time for everything to come up
OWN_CALM = 5 * 60          # after a restart from the dashboard
LOCK_CALM = 3 * 3600       # a machine that is stopped while Proxmox backs it up
_ip_owner = {}             # address -> machine id, remembered because a stopped machine has no address
_own_work = {}             # machine id -> calm until (restarted from the dashboard)
_locked = {}               # machine id -> since when it has been stopped and locked


def _bad_now(store, key):
    s = _nt[store].get(key) or {}
    return bool(s.get("sent") or s.get("since"))


def _busy_by_us(gid, now):
    with _job_lock:
        if _job["running"] and gid in _job["guests"] and _job["guests"][gid].get("state") != "skipped":
            return True
    return now < _own_work.get(gid, 0)


def _host_booting(now):
    with _px_lock:
        up = ((_px["data"] or {}).get("node") or {}).get("uptime")
        return bool(up) and not _px["error"] and int(up) + now - _px["at"] < BOOT_CALM


def _together(store, key, first):
    """The other one broke at about the same time (or later), so an old fault never hides a new one."""
    s = _nt[store].get(key) or {}
    return _bad_now(store, key) and (s.get("first") or s.get("since") or 0) > first - 600


def _explained(host, now, muted=False, me=None, nas=True):
    """True while something else explains it, so it needs no message of its own. The other one must really send
    its message (not muted, not switched off), else this one would be lost."""
    n = ntfy_cfg()
    first = me["first"] if me and me.get("since") and me.get("first") else now
    sends = lambda kind, quiet: muted or not n["on"] or (n["events"].get(kind) and not quiet)
    if nas and any(k.rsplit(":", 1)[0] == host and _together("synona", k, first) and sends("services", k in n["mute"]["syno"])
                   for k in list(_nt["synona"])):
        return True
    gid = _ip_owner.get(host)
    if gid is None:
        return False
    return (_busy_by_us(gid, now) or _host_booting(now) or now - _locked.get(gid, 0) < LOCK_CALM
            or (_together("host", "host", first) and sends("proxmox", n["mute"]["host"]))
            or (_bad_now("guests", gid) and sends("proxmox", gid in n["mute"]["guests"])))


def _also_down(match):
    """Cards that are down right now at the addresses match() accepts."""
    res = status().get("results", {})
    out = []
    for g in load_services().get("groups", []):
        for it in g.get("items", []):
            r = res.get(f'{it.get("host")}:{it.get("port")}')
            if r and not r.get("up") and match(it["host"]) and (it.get("name") or it["host"]) not in out:
                out.append(it.get("name") or it["host"])
    return out


def _with_also(text, names, most=6):
    return text + (f"\nAlso down because of this: {_names(names, most)}" if names else "")


def _learn_owners(cfg, data):
    for gid, e in (cfg.get("guests") or {}).items():
        if isinstance(e, dict) and e.get("ip"):
            _ip_owner[e["ip"]] = str(gid)
    with _px_lock:
        ips = dict(_px["ips"])
        if data and time.time() - _px["ips_at"] > 900 and not _px["ips_busy"]:
            _px["ips_busy"] = True
            threading.Thread(target=_refresh_ips, args=(cfg, data["node"]["name"], data["guests"]), daemon=True).start()
    for gid, lst in ips.items():
        for ip in lst:
            _ip_owner[ip] = str(gid)


def notify(kind, title, body, prio=3, tags=(), urgent=False):
    """Queues a message. kind is one of NOTIFY_EVENTS, or "security" (always sent when messages are on); urgent ones ignore quiet hours."""
    n = ntfy_cfg()
    if not (n["on"] and n["topic"] and (kind == "security" or n["events"].get(kind))):
        return
    if paused(n) and kind not in PAUSE_LET:
        return                                       # still in the history; what is down afterwards is told then
    with _nt_lock:
        _nt["queue"].append({"title": title, "body": body, "prio": prio, "tags": list(tags),
                             "urgent": urgent, "at": time.time()})
        del _nt["queue"][:-30]                      # never more than 30 waiting


def _flush(n):
    with _nt_lock:
        q = list(_nt["queue"])
    for msg in q:
        m = dict(msg)
        if is_quiet(n, msg["at"]) and not msg["urgent"]:
            m["prio"] = min(m["prio"], 2)            # quiet hours: no sound
        if time.time() - msg["at"] > 180:            # sent late (e.g. the internet was down)
            m["body"] += f"\n(happened at {_now_local(n, msg['at'])[1]})"
        try:
            ntfy_send(n, m)
        except NtfyRejected as exc:                  # drop only this one, so it never holds up the rest
            print(f"ntfy rejected a message: {exc}", file=sys.stderr, flush=True)
            with _nt_lock:
                _nt["error"] = str(exc)
                if msg in _nt["queue"]:
                    _nt["queue"].remove(msg)
            continue
        except OSError as exc:
            with _nt_lock:
                _nt["error"] = str(exc)
            return                                   # try again next round, in the same order
        with _nt_lock:
            if msg in _nt["queue"]:
                _nt["queue"].remove(msg)
            _nt.update(error=None, sentAt=int(time.time()), lastTitle=msg["title"])


def _names(lst, most=4):
    return ", ".join(lst[:most]) + (f" and {len(lst) - most} more" if len(lst) > most else "")


def _mins(sec):
    sec = max(0, int(sec))
    if sec < 3600:
        return f"{max(1, sec // 60)} min"
    return f"{sec // 3600} h {sec % 3600 // 60} min"


def _watch(store, key, bad, now, label, hold=False):
    """Tracks one thing that can be down. Returns 'down' once it has been bad for DOWN_AFTER,
    'up' when it comes back after a 'down', else None. While hold is true (something else explains it) the
    clock starts over, so if it is still down when that is over, it is told after all."""
    s = store.setdefault(key, {"since": None, "sent": False, "label": label})
    s["label"] = label
    if bad:
        if s["since"] is None:
            s["since"] = s["first"] = now
        if hold and not s["sent"]:
            s["since"] = now
            return None
        if not s["sent"] and now - s["since"] >= DOWN_AFTER:
            s["sent"] = True
            return "down"
    else:
        if s["sent"]:
            s["back_after"] = now - (s.get("first") or s["since"] or now)      # how long it was gone in all
            s.update(since=None, sent=False)
            return "up"
        s["since"] = None
    return None


def _check_services(now):
    names = {}
    for g in load_services().get("groups", []):
        for it in g.get("items", []):
            if it.get("host") and it.get("port") and it.get("type") not in ("ups", "synology", "pihole", "pbs"):
                names.setdefault(f'{it["host"]}:{int(it["port"])}', []).append(it.get("name") or it["host"])
    res = status().get("results", {})
    muted = set(ntfy_cfg()["mute"]["svc"])
    down, up = [], []                                # (name, sends messages, when or how long)
    for key, who in names.items():
        r = res.get(key)
        if r is None:
            continue
        bad, quiet = not r.get("up"), key in muted
        what = _watch(_nt["svc"], key, bad, now, " / ".join(who),
                      hold=bad and _explained(key.rsplit(":", 1)[0], now, quiet, _nt["svc"].get(key)))
        s = _nt["svc"][key]
        if what == "down":
            down.append((s["label"], not quiet, s.get("first") or now))
        elif what == "up":
            up.append((s["label"], not quiet, s.get("back_after", 0)))
    for key in list(_nt["svc"]):
        if key not in names:
            del _nt["svc"][key]                      # card removed: forget it
    title = lambda lst, one, many: one.format(lst[0][0]) if len(lst) == 1 else many.format(len(lst))
    if down:
        T = ("🔴 {} is down", "🔴 {} services are down")
        hist_add("problem", title(down, *T), "" if len(down) == 1 else _names([d[0] for d in down], 50), min(d[2] for d in down))
        if (lst := [d for d in down if d[1]]):
            notify("services", title(lst, *T), f"Not answering for {_mins(DOWN_AFTER)}." if len(lst) == 1 else _names([d[0] for d in lst]), 4, ["red_circle"])
    if up:
        T = ("✅ {} is up again", "✅ {} services are up again")
        body = lambda lst, most: f"It was down for {_mins(lst[0][2])}." if len(lst) == 1 else _names([u[0] for u in lst], most)
        hist_add("problem", title(up, *T), body(up, 50))
        if (lst := [u for u in up if u[1]]):
            notify("services", title(lst, *T), body(lst, 4), 3, ["white_check_mark"])


def _check_ups(now):
    targets = _ups_targets()
    with _ups_lock:
        data = {k: dict(v) for k, v in _ups["data"].items()}
    muted = set(ntfy_cfg()["mute"]["ups"])
    for key, it in targets.items():
        if it.get("type") != "ups":
            continue
        push = key not in muted
        r = data.get(key)
        if not r or not r.get("ok"):
            continue
        name = it.get("name") or "UPS"
        s = _nt["ups"].setdefault(key, {"bat": False, "low": False, "start": None, "lowest": None})
        if r.get("onBattery"):
            if not s["bat"]:
                s.update(bat=True, start=now, lowest=r.get("charge"))
                bits = [f"{r['charge']}%" if r.get("charge") is not None else "",
                        f"{r['minutes']} min runtime" if r.get("minutes") is not None else ""]
                tell("ups", "⚡ Power cut: UPS on battery", f"{name}: " + " · ".join(b for b in bits if b),
                     5, ["zap"], urgent=True, push=push)
            if r.get("charge") is not None:
                s["lowest"] = min(x for x in (s["lowest"], r["charge"]) if x is not None)
            low = r.get("battery") in ("low", "depleted") or (r.get("charge") is not None and r["charge"] <= 30)
            if low and not s["low"]:
                s["low"] = True
                tell("ups", "🪫 UPS battery is low",
                     f"{name}: {r.get('charge', '?')}% left, about {r.get('minutes', '?')} min.", 5, ["warning"], urgent=True, push=push)
        elif s["bat"]:
            took = _mins(now - (s["start"] or now))
            lowest = f" · lowest {s['lowest']}%" if s["lowest"] is not None else ""
            tell("ups", "🔌 Power is back", f"{name} ran on battery for {took}{lowest}.", 3, ["electric_plug"], push=push)
            s.update(bat=False, low=False, start=None, lowest=None)


SYNO_BAD_DISK = ("crashed", "system partition failed")
SYNO_BAD_POOL = ("degraded", "crashed")


def _check_synology(now):
    """A Synology card: not answering for 2 min, and problems the NAS itself reports (disk, pool, fan, power)."""
    targets = _ups_targets()
    with _ups_lock:
        data = {k: dict(v) for k, v in _ups["data"].items()}
    muted = set(ntfy_cfg()["mute"]["syno"])
    live = set()
    for key, it in targets.items():
        if it.get("type") != "synology":
            continue
        push = key not in muted
        live.add(key)
        name = it.get("name") or "Synology"
        r = data.get(key)
        if r is None:
            continue                                 # not read yet
        what = _watch(_nt["synona"], key, not r.get("ok"), now, name)
        if what == "down":
            also = _also_down(lambda h, me=it["host"]: h == me)
            tell("services", f"🔴 {name} is not answering", _with_also(f"No answer for {_mins(DOWN_AFTER)}.", also), 4, ["red_circle"], push=push,
                 note=_with_also("", also, 50).strip(), at=_nt["synona"][key].get("first"))
        elif what == "up":
            tell("services", f"✅ {name} answers again", f"It was gone for {_mins(_nt['synona'][key].get('back_after', 0))}.", 3, ["white_check_mark"], push=push)
        if not r.get("ok"):
            continue
        issues = []
        if r.get("status") == "failed":
            issues.append("System status: failed")
        if r.get("power") == "failed":
            issues.append("Power supply: failed")
        if r.get("fans") == "failed":
            issues.append("Fan: failed")
        issues += [f'{d.get("name")}: {d.get("status")}' for d in r.get("disks") or [] if d.get("status") in SYNO_BAD_DISK]
        issues += [f'{p.get("name")}: {p.get("status")}' for p in r.get("pools") or [] if p.get("status") in SYNO_BAD_POOL]
        s = _nt["syno"].setdefault(key, {"issues": []})
        new = [x for x in issues if x not in s["issues"]]
        if new:
            tell("services", f"⚠️ {name} needs attention", "\n".join(issues), 5, ["warning"], urgent=True, push=push)
        elif s["issues"] and not issues:
            tell("services", f"✅ {name} is healthy again", "No more disk or pool problems.", 3, ["white_check_mark"], push=push)
        if [x for x in issues if x not in s["issues"]]:
            s["at"] = now
        s["issues"] = issues
    for store in ("syno", "synona"):
        for key in list(_nt[store]):
            if key not in live:
                del _nt[store][key]


def _check_pbs(now):
    """A backup server card: not answering for 2 min, damaged backups, almost full, failed jobs."""
    muted = set(ntfy_cfg()["mute"]["pbs"])
    data, live = dict(_pbs["last"]), set()
    for key, it in _pbs_targets().items():
        push = key not in muted
        live.add(key)
        name = it.get("name") or "Proxmox Backup Server"
        r = data.get(key)
        if r is None or r.get("why") == "setup":
            continue
        what = _watch(_nt["pbsna"], key, r.get("why") == "down", now, name,
                      hold=r.get("why") == "down" and _explained(it["host"], now, not push, _nt["pbsna"].get(key)))
        if what == "down":
            tell("services", f"🔴 {name} is not answering", f"No answer for {_mins(DOWN_AFTER)}. New backups can't be saved while it is off.", 4, ["red_circle"], push=push,
                 note="New backups can't be saved while it is off.", at=_nt["pbsna"][key].get("first"))
        elif what == "up":
            tell("services", f"✅ {name} answers again", f"It was gone for {_mins(_nt['pbsna'][key].get('back_after', 0))}.", 3, ["white_check_mark"], push=push)
        if r.get("why") in ("down", "api"):
            continue                                 # no news about the backups themselves
        issues = r["issues"] if r.get("ok") else ["The dashboard can't read it: " + ("certificate changed" if r.get("why") == "cert" else "the token is not accepted")]
        s = _nt["pbs"].setdefault(key, {"issues": []})
        if [x for x in issues if x not in s["issues"]]:
            hot = any("damaged" in x or "almost full" in x for x in issues)
            tell("services", f"⚠️ {name} needs attention", "\n".join(issues), 5 if hot else 4, ["warning"], push=push)
        elif s["issues"] and not issues:
            tell("services", f"✅ {name} is healthy again", "No more problems with the backups.", 3, ["white_check_mark"], push=push)
        if [x for x in issues if x not in s["issues"]]:
            s["at"] = now
        s["issues"] = issues
    for store in ("pbs", "pbsna"):
        for key in list(_nt[store]):
            if key not in live:
                del _nt[store][key]


def _check_proxmox(now):
    cfg = load_config()
    if not pve_ready(cfg):
        return
    with _px_lock:
        data = _px["data"] if time.time() - _px["at"] < 60 and not _px["error"] else None
    err = None
    if data is None:
        try:
            data = pve_collect(cfg)
            with _px_lock:
                _px.update(at=time.time(), data=data, error=None)
        except PveError as exc:
            err = str(exc)
    mute = ntfy_cfg(cfg)["mute"]
    _learn_owners(cfg, data)
    what = _watch(_nt["host"], "host", err is not None, now, "Proxmox host")
    if what == "down":
        also = _also_down(lambda h: h in _ip_owner)
        tell("proxmox", "🔴 The Proxmox host is not answering", _with_also(f"No answer for {_mins(DOWN_AFTER)}.", also), 5, ["red_circle"],
             urgent=True, push=not mute["host"], note=_with_also("", also, 50).strip(), at=_nt["host"]["host"].get("first"))
    elif what == "up":
        tell("proxmox", "✅ The Proxmox host answers again", f"Gone for {_mins(_nt['host']['host'].get('back_after', 0))}.", 3, ["white_check_mark"],
             push=not mute["host"])
    if err or not data:
        return
    stopped, started, ids = [], [], []
    seen = set()
    for g in data.get("guests", []):
        gid = str(g["id"])
        off = g.get("status") != "running"
        if off and g.get("lock"):
            _locked.setdefault(gid, now)
        else:
            _locked.pop(gid, None)
        if not g.get("onboot"):
            continue                                 # only machines that are meant to run
        seen.add(gid)
        label = f'{"CT" if g["type"] == "lxc" else "VM"} {g["id"]} {g["name"]}'
        what = _watch(_nt["guests"], gid, off and not g.get("lock"), now, label,
                      hold=_busy_by_us(gid, now) or _host_booting(now))
        if what == "down":
            stopped.append((label, gid not in mute["guests"])); ids.append(gid)
        elif what == "up":
            started.append((label, gid not in mute["guests"]))
    for gid in list(_nt["guests"]):
        if gid not in seen:
            del _nt["guests"][gid]
    title = lambda lst, one, many: one.format(lst[0][0]) if len(lst) == 1 else many.format(len(lst))
    if stopped:
        T = ("⏹ {} has stopped", "⏹ {} machines have stopped")
        also = _also_down(lambda h: _ip_owner.get(h) in ids)
        text = lambda lst, most: "It starts at boot, but it is not running now." if len(lst) == 1 else _names([x[0] for x in lst], most)
        hist_add("problem", title(stopped, *T), _with_also(text(stopped, 50), also, 50), min(_nt["guests"][i].get("first") or now for i in ids))
        if (lst := [x for x in stopped if x[1]]):
            notify("proxmox", title(lst, *T), _with_also(text(lst, 4), also), 4, ["stop_button"])
    if started:
        T = ("▶️ {} is running again", "▶️ {} machines are running again")
        text = lambda lst, most: "All good again." if len(lst) == 1 else _names([x[0] for x in lst], most)
        hist_add("problem", title(started, *T), "" if len(started) == 1 else text(started, 50))
        if (lst := [x for x in started if x[1]]):
            notify("proxmox", title(lst, *T), text(lst, 4), 3, ["arrow_forward"])


def _pause_over(n, now):
    """The pause has ended: tells once what went down in the meantime and is still down."""
    since, mute = n["pause"]["from"], n["mute"]
    left = []
    for store, m in (("host", None), ("guests", "guests"), ("synona", "syno"), ("pbsna", "pbs"), ("svc", "svc")):
        for key, s in _nt[store].items():
            quiet = mute["host"] if m is None else key in mute[m]
            if s.get("sent") and not quiet and n["events"].get("proxmox" if store in ("host", "guests") else "services") \
                    and (s.get("first") or s.get("since") or now) >= since - DOWN_AFTER:
                left.append(s["label"])
    for store, m in (("syno", "syno"), ("pbs", "pbs")):
        targets = _ups_targets() if store == "syno" else _pbs_targets()
        for key, s in _nt[store].items():
            if s.get("issues") and s.get("at", now) >= since and key not in mute[m] and n["events"].get("services"):
                left.append(f'{(targets.get(key) or {}).get("name") or key}: {", ".join(s["issues"][:3])}')
    with _file_lock:
        cfg = load_config()
        if isinstance(cfg.get("ntfy"), dict) and _pause_clean(cfg["ntfy"].get("pause")) == n["pause"]:
            cfg["ntfy"].pop("pause", None)
            write_json(CONFIG, cfg, 0o600)
    n["pause"] = None
    if left:
        notify("services" if n["events"].get("services") else "proxmox", "⏸ The pause is over, but something is still wrong",
               _names(left, 8), 4)


def _check_updates(n, now):
    st = read_json(NOTIFY_STATE, {})
    st = st if isinstance(st, dict) else {}
    changed = False
    cur = version()
    if st.get("version") and st["version"] != cur:
        tell("updates", f"⬆️ Dashboard updated to v{cur}", f"From v{st['version']}.", 2, ["arrow_up"], cat="update")
    if st.get("version") != cur:
        st["version"] = cur; changed = True
    mins, _, day = _now_local(n, now)
    if n["on"] and n["topic"] and not paused(n, now) and mins >= SUMMARY_AT and st.get("day") != day:
        st["day"] = day; changed = True
        lines, sig = [], []
        cfg = load_config()
        pend = read_json(PENDING, {})
        names = {}
        with _px_lock:
            for g in (_px["data"] or {}).get("guests", []):
                names[str(g["id"])] = g["name"]
        waiting = [(gid, r) for gid, r in pend.items()
                   if gid in (cfg.get("guests") or {}) and isinstance(r, dict) and r.get("n")]
        if waiting:
            sec = sum(int(r.get("s") or 0) for _, r in waiting)
            lines.append(f"{len(waiting)} machine{'s have' if len(waiting) != 1 else ' has'} updates"
                         + (f" ({sec} security)" if sec else "") + ": "
                         + _names([names.get(gid, gid) for gid, _ in waiting]))
            sig += [f"{gid}" for gid, _ in waiting]
        with _info_lock:
            apt = clone_json(_info["apt"]) if _info["apt"] else None
        if apt and apt.get("n"):
            lines.append(f"Proxmox host: {apt['n']} updates")
            sig.append("host")
        if apt and apt.get("reboot"):
            lines.append("Proxmox host: restart to use the new kernel")
            sig.append("kernel")
        vi = version_info()
        if vi.get("newer") and not vi.get("autoUpdate"):
            lines.append(f"Dashboard v{vi['latest']} is ready to install")
            sig.append("dash" + str(vi["latest"]))
        sig = ",".join(sorted(sig))
        if lines and (sig != st.get("sig") or now - st.get("sigAt", 0) > 7 * 86400):
            notify("updates", "🔄 Updates are waiting", "\n".join(lines), 2, ["arrows_counterclockwise"])
            st.update(sig=sig, sigAt=int(now))
        elif not lines:
            st.pop("sig", None)
    if changed:
        with _file_lock:
            cur_st = read_json(NOTIFY_STATE, {})
            if isinstance(cur_st, dict) and "down" in cur_st:
                st["down"] = cur_st["down"]
            write_json(NOTIFY_STATE, st, 0o600)


def _nt_snapshot():
    """What has been reported as down, so a restart of the dashboard doesn't report it again."""
    return {"svc": sorted(k for k, v in _nt["svc"].items() if v.get("sent")),
            "guests": sorted(k for k, v in _nt["guests"].items() if v.get("sent")),
            "host": bool(_nt["host"].get("host", {}).get("sent")),
            "ups": {k: v["start"] for k, v in _nt["ups"].items() if v.get("bat")},
            "synona": sorted(k for k, v in _nt["synona"].items() if v.get("sent")),
            "syno": {k: v["issues"] for k, v in _nt["syno"].items() if v.get("issues")},
            "pbsna": sorted(k for k, v in _nt["pbsna"].items() if v.get("sent")),
            "pbs": {k: v["issues"] for k, v in _nt["pbs"].items() if v.get("issues")}}


def _nt_restore():
    try:
        st = read_json(NOTIFY_STATE, {})
    except (OSError, ValueError):
        st = {}
    d = st.get("down") if isinstance(st, dict) and isinstance(st.get("down"), dict) else {}
    now = time.time()
    for store in ("syno", "pbs"):
        for k, issues in (d.get(store) or {}).items() if isinstance(d.get(store), dict) else []:
            if isinstance(issues, list):
                _nt[store][str(k)] = {"issues": [str(x) for x in issues][:50]}
    for store, keys in (("svc", d.get("svc")), ("guests", d.get("guests")), ("synona", d.get("synona")), ("pbsna", d.get("pbsna"))):
        for k in keys if isinstance(keys, list) else []:
            _nt[store][str(k)] = {"since": now - DOWN_AFTER, "sent": True, "label": str(k)}
    if d.get("host"):
        _nt["host"]["host"] = {"since": now - DOWN_AFTER, "sent": True, "label": "Proxmox host"}
    for k, start in (d.get("ups") or {}).items() if isinstance(d.get("ups"), dict) else []:
        _nt["ups"][str(k)] = {"bat": True, "low": False, "start": start, "lowest": None}
    return _nt_snapshot()


def _nt_persist(snap):
    with _file_lock:
        st = read_json(NOTIFY_STATE, {})
        st = st if isinstance(st, dict) else {}
        st["down"] = snap
        write_json(NOTIFY_STATE, st, 0o600)


def _notify_loop():
    time.sleep(45)                                   # let the first status and UPS readings come in
    saved = _nt_restore()
    while True:
        try:
            n = ntfy_cfg()
            on = n["on"] and n["topic"]
            now = time.time()
            if n["pause"] and not paused(n, now):
                _pause_over(n, now)
            # always looked at, for the history. The causes (host, machines, NAS) before what they explain
            for part in (_check_ups, _check_proxmox, _check_synology, _check_pbs, _check_services):
                try:
                    part(now)
                except Exception as exc:             # noqa: BLE001 - one broken part must not stop the rest
                    print(f"notify {part.__name__}: {exc}", file=sys.stderr, flush=True)
            try:
                _check_updates(n, now)
            except Exception as exc:                 # noqa: BLE001
                print(f"notify updates: {exc}", file=sys.stderr, flush=True)
            if on:
                _flush(n)
            else:
                with _nt_lock:
                    _nt["queue"].clear()
            snap = _nt_snapshot()
            if snap != saved:
                _nt_persist(snap)
                saved = snap
        except Exception as exc:                     # noqa: BLE001 - never let the loop die
            print(f"notify loop: {exc}", file=sys.stderr, flush=True)
        time.sleep(NOTIFY_EVERY)


def notify_paused_until():
    n = ntfy_cfg()
    return n["pause"]["until"] if n["on"] and paused(n) else None


def notify_view():
    n = ntfy_cfg()
    with _nt_lock:
        return {**n, "waiting": len(_nt["queue"]), "error": _nt["error"], "sentAt": _nt["sentAt"],
                "lastTitle": _nt["lastTitle"], "quietNow": is_quiet(n), "pausedUntil": n["pause"]["until"] if paused(n) else None}


def notify_save(body):
    """Validates and saves the notification settings from Page settings."""
    with _file_lock:
        cfg = load_config()
        n = ntfy_cfg(cfg)
        if "server" in body:
            srv = str(body["server"] or "").strip().rstrip("/") or NTFY_DEFAULT
            if not re.fullmatch(r"https?://[A-Za-z0-9.\-\[\]:]{1,200}(/[A-Za-z0-9._~\-/]{0,100})?", srv):
                raise ValueError("The ntfy server must be an address like https://ntfy.sh")
            n["server"] = srv
        if body.get("newTopic") or ("on" in body and body["on"] and not n["topic"]):
            n["topic"] = new_topic()
        if "topic" in body and body["topic"]:
            t = str(body["topic"]).strip()
            if not TOPIC_RE.match(t):
                raise ValueError("The topic must be 16-64 letters, digits, - or _ (long, so nobody can guess it)")
            n["topic"] = t
        if "on" in body:
            n["on"] = bool(body["on"])
        if isinstance(body.get("events"), dict):
            for k in NOTIFY_EVENTS:
                if k in body["events"]:
                    n["events"][k] = bool(body["events"][k])
        if "quiet" in body:
            n["quiet"] = bool(body["quiet"])
        for k in ("qFrom", "qTo"):
            if k in body:
                if not HM_RE.match(str(body[k])):
                    raise ValueError("Quiet hours must be times like 22:00")
                n[k] = str(body[k])
        if isinstance(body.get("mute"), dict):
            n["mute"] = _mute_clean(body["mute"])
        if "pause" in body:                          # minutes; 0 = messages on again now
            m, now = body["pause"], int(time.time())
            if isinstance(m, bool) or not isinstance(m, int) or not 0 <= m <= PAUSE_MAX:
                raise ValueError("A pause can be up to 48 hours")
            p = n["pause"]
            if m:
                n["pause"] = {"from": p["from"] if p else now, "until": now + m * 60}
            elif p:
                n["pause"] = {"from": p["from"], "until": min(p["until"], now)}   # the loop tells what is still down
        if "tz" in body and TZ_RE.match(str(body["tz"] or "")):
            n["tz"] = str(body["tz"])
        if "click" in body and ORIGIN_RE.match(str(body["click"] or "")):
            n["click"] = str(body["click"])
        cfg["ntfy"] = n
        write_json(CONFIG, cfg, 0o600)
    return notify_view()


def notify_test():
    n = ntfy_cfg()
    if not n["topic"]:
        raise ValueError("Turn notifications on first")
    quiet = " (quiet hours now: no sound)" if is_quiet(n) else ""
    ntfy_send(n, {"title": "👋 Hello from your homelab", "prio": 2 if quiet else 3, "tags": ["wave"],
                  "body": f"Notifications work.{quiet}"})
    with _nt_lock:
        _nt.update(error=None, sentAt=int(time.time()), lastTitle="Test message")



# ---------------------------------------------------------------- HTTP

# ---------------------------------------------------------------- home-screen app (icons and manifest, built in)
# The icons live in this file so no extra files need installing or updating.
ICONS = {
    "/icon-180.png": (
        "iVBORw0KGgoAAAANSUhEUgAAALQAAAC0CAIAAACyr5FlAABe4UlEQVR42qW9ya9ld7YmtL6197kRNyLc903aaWfntLN9VSVRNAUlhBgBElMEQoyYl4QY8x/A"
        "iAEDJGZIpUIgEKgESDyqSqV61KvnTDfpLu1wG+EubUd379m/9TH4dWv99j4nwq8ir5znnnvavddezbe+9S384t/6r80oAgEgKhARFQgE9U4IIPlXEZ0UAjMR"
        "QPJd5a/lt/xc1t9JmSaQYkaAzH8Qtv+ShOS7KaQISU4KI80MwvwcCkFS8gOs3RaS+SmTmBnNpDyGIpb/2l62voXlJ00TlrTUv1r5JPGJFGsPEOGkWJbUHyAU"
        "Wn1lo3/9/DlFVGVZFmmfliZbr1zf0QABZFkWSLmn/al8i3ajfoxJJxFJltqRFyEEIswnhULUg57/TaoUMTM5/G9ORjOivJgJIGIQLe8CoL4mICynn2bdNvI9"
        "4j4KQCHKp6un3YyoVlA/v/u47v78GDNafXI/duEclDubAZmxmMrKIMLB7WcUKeVTSGM5r+VsxSeynmmhpGQi9TPkD3P4rENIIiUrRiOsJugebGwvSBogqpJS"
        "Ev8WK2PyJlW+SzGOer7CkS7mwnyOSE4TKWZJ+hlmfxpFgBnlfBcP4f0E8o3iHPpfAQjo3Ul9lkT/UW0LgABguVO6JRVrYbH4clssvwuokg2S5UIQikCF1u+s"
        "Xwzt8+Q7Qeb7sqFSBGD+1GT+TPk/3aBFhChvlT8Z8u/lmSDbN872X24I63clISAEJJv/jW8CCgX9/8B4QfWHl8cAw8uWwwZ/VY3eux9kf6e4010DQ7cjZ04Q"
        "EVH3yv6nnut8CENkqfeIFkuB+2s55PlO7cbUbMv/+Bevt9EeXyObe67/7M1Yh4MTH+Nu0zm6bsnt+cRwT7wNrP/GAwd1/c99fviLh/1JXD2JG6cNR6IAY7ze"
        "eskNPx3vpPuF2r+1dxv9v7J1Z70cym2VagQQBfI91TLy7WoZAACFN6ZmNC53QTAdcXYPFpc2Gkp/TP/k0j+qCLbPeriyxV0S7vb64kTxcdVDijvXIjX+ukc3"
        "2wuPqf5BwleV4Y0Z/P72jbsYzmAGPTNheH54Xcztc8WP5TxEtwawBIh2ra99E8YDiuyVWwAo3xTOH2fvXQ4367sRqGkO3YdHiZvIjyzuncXQXOZVUx64aNud"
        "LoMD7qHaH6HhnZvxrbx2vav9p9wAD1ys2Lh4h2wsJz1S054xi2r3CMkcw0rQvId/9VQcdi0QEZlRD3O/WP3V0y4+wJ1z52zbw+Ae3HMakLn8YT929UTkw0zG"
        "g1vPVs5rwnloobwf3e6XS+R26VUzHsYg7k4E1m+8feZcLu0OAkdr2LIw9hcol8FwteYn14SU/j0YbemY52jPFRl90D1FFZ/W5aPNefBgMc100aO73xZPXA4B"
        "ibFG2qVdPDQBF2hZEsX+qmQ/TWtfjHoEw6VfS6yay8J5q3AZ1yS0n+SeCIarJfiPtdXI4XMTzmJ8AqJDHx5br/1YuyH6NalJtlA2PuTor+leC6MzCQdq/BIM"
        "H3fO6btLD8UXLzF5dNkABTGvlGYI7vvly6VcLz7UtNK7FVA+AQ92Qm8lbMWxOPsKx6A/C+4Nmsdy9XTI8tAtaXzYKuK0v63vGe6qwW88mfllrRbe48fBmE23"
        "r1WMpFo7gv+ToYIpDkU6JsVjDmQVUeeYq2Gd5MPnHDFtjLWMeC/iAj9zApHPVTfqcsV7P8uhGiiVn8stWkUacohVlsB+Yyt1aD7iLiHau6BVBTTEyB5Eqkmt"
        "Ino8ZTHOSq1mS/3oSxhnCcWFVse5ThTjZbVlIoerGI7+RUNQwOA2ZEi6IRvFp6xKjwCKiA4WBuhYqqBZ4fBpcbgiHdIjXzg48HbDTx8qDsHVadmuAyArzyzc"
        "CPKI0FJNxQarAXvVXr8uXV3vCvz2T/yfxMFHvnRal1Dk9ylruuc4cCAciO7z0YwYrREz7zzKucuwDkn4/KHlGR0IymCTtEsENZsdYj9G9yf9bue7c4gQSoGQ"
        "Vm5/41QyAgwBqjrmg8dspfqBmFwWVL/HIM31h4qYgD3k58vHMBgpq4VRAK1PFH9+UF02/Xfo4bc7IDkYYhrgXkrZDZ/p84yNEt+lxFjVLPDAX/4u1SH2s11s"
        "jObPbkMwQ4Ar6afLxupt+uyP8KdmxAbQT5bLGOBK3o0AFHELHozX7kkcQxvW1UQzYlTIoRyX5plRENtar+WDydojQcdyW6FZUz6HOGdkH/F4CDeLsq3YO4ey"
        "IpZBCGYpw+kPyasHzD1A24ITQh+mZR/FO3TQf5VOc/3ZZTsxxCFXsE5EPCjVa6H4BPfbYDlr37F1E74oFHdR9PPXCgTUHK0YCQHRGL3KBaBSW3Hl4shPUAgb"
        "CuXQTtTvwQC6sD5T/FH3noM5rOAY5Lz2HGhVas9JZcRSfVpaGxwe52z4VUz+2jmq11Xt3VWQQJyrXhcH1U2h5l/rCLIqNdGizgrP8Kdz3c5aJbcbNzYyGPRA"
        "2iyjdnB6SwMKWOl9kq7/mc81NWe8QhGaCKAoFsAWWWu531JXxs9Fjrh/eYP+Ded2B1cBnB056s4konCtBYdqpcC6B+QLLX8R5bPoII8DuXQ1CfqewRgLQmJ/"
        "IBZswJItQDMGEt+t8H9ifCX2+qtSC0KXonWTPWrTKxpU6AIOqPMAdblTRQhSYGRpIEppSGs7o+36YOsx1roOG+i4kEbxKBEDbErOqqDlHpnGwmFdSqgAk/Z0"
        "OT9GyyVeXyHGF4qo5rSOIKnDsdbaTK+fikqaTiLWMyeKCq3f6P63uGhSVPOlUwrCks2UkK4iFp+iQlOFZoecL9jCEVCh1f5wvkytZo5UFWV4EYqKmLA8sn7I"
        "mn2KKWRSdbVtIyL0nwrLkEKoQHN/trIUpJEQtPfuM+uARkJ9l6718Bv7RertRqEBVZWkGFtIW1cxc+xuuYsdEuuUrU6mL1XgcDD40jcXIQCs4XzNUnMXOjTT"
        "IQG2d10Q9myUHo32IapDm+X1S8njAVg448QAOsKh7mjAbMkcK/7kAlzBzOAA8jXEAc+CGgqu2thvfKtiHJlbk6NF7QGU3gpq1oBMJrF6oDMlhcgXkth2Heai"
        "Ze86CBlak6RA5mSSSM2MgfplK/+CcMlyyzQAGgu9IOQbNQQ1E2k5BymZc0TffeuXl2sr1O9vRrPmrzfJO/1Grlsy2Seyp7aeW28AklKkjW2Tg6zxr0RgZusH"
        "1Oeav7KNBlIm9xSUs1qz0kZOKzVnpnSoSCpRqCdrLcfsXbPuWoRkotVEn5mf1MhAYO3PFUdrOVinZArXwnBtseo5AoC0bq/5OxBrGFn36gDHHQx4ab8ZHcZA"
        "m1k3O9epJHxVvIVz9iyv9HsF/fA64D021LjZHAnINw6Xfr2sccAqPOrDzFWqV9WISxMAiudQaClNwXqhWzmBmTBG0ADCIAJoDyUUEKj2Yf3j++ovHzQNXJ8R"
        "GJy3GjL32vJFLD5669N3OtDZR0PKd5ydEGF08ijUexwO5hFOC4+h50foMpttzfAWIY6HwNdT+fxPA6EFCkyAst7J0rktTpxSLMOkJqPIF5yZEDCjVRaXCWr2"
        "1QNz7/jd5dTPPAwR38VADt/ju3eUjT7khj+465k4/IB7f+phpsaWWX0fyzj8eEY6WY4mtdNUKHUO81PBBNFMhcy9hxwX6FwXWp4vJgAhKkYxFVKgEOsFrAFa"
        "+K+1lV2hlNa7O8AEOeQ5jvsRiusgRxDbAynsDbij1/S6RXacBHdPJ2XrAWsr4V/n9dZ97s0/cUhIXV+opoGgaL6CFMpCoJsgmicBIEJRYAZ2k+yybzEm4/li"
        "+z3PF9dZIqhiJEyoyKxxFREVs0pDFcewIodWxBHjwN1Di7eHgYUzWgwb5tITR/KeI4lsOOgAO+KuJsUBVeE2hLJxLu8poOBwswa1oh1RMxmQZIoC2T5y+aoQ"
        "EBMwqyRigl7e6ZUTnEwy5dKl5stGLsnunKcbt+272zCKAqy42WQiCrHsfdg8eEu+YvFWcfkR7Zo70oN43Q+o2OqkVk/EsQFW34sZ2Ii8ltJhocO2OJw8HnLN"
        "h/KManXcSCy4cXHTnVp+X7fBLetepzHc6Ps6XstgGYCS1UQwARC9fDI/fIqLczmiaCULhRQlFNipXjlJ91/kVzd56xyTCkq6QTERBRNz/ssaXCqbfgTFVqdf"
        "hHM9z+2PjL1u2bIPdKjVRxASrkfSu2XkKhOk4/rQJSXkyL4m41lARyIph1POjqBuN1xHjjcPZhvcjB6hNTc8f+2kENnrDkmGZjq2Yqq3AX3o0vTAiShEKBPE"
        "jPvUALFc+mJWQGXhdOlETk/syxv25XeCSSRlRDUDdzW+QJLUgZIeWg5cg+VbzRtXZ0eQWokpWNtHIHN1Fi+8VylABrIvLM1ZelSaAyGlGZPDtTss4u5Zw8GN"
        "cbuiusiIaQ+svS3/weOZDo9yhenegGNXCwJSS2FSMgMVKGQSgUyPXZ4evGjJMEEodr7MD52ePPfQ/PiV6dIJRezGnf21b8/e/zJ9cxO7Kdcp02P3GSR98Z1M"
        "kzCBKpORlWaFRosQN2RzMHHOD5zrYe8Ql0SmUYtHldvLEPrh+o7o9lKICxWeZD/nrG7D/Up6ULmde0QmvWv30fmV1unEEJ54IL9ZDdpxK628S0/G05jXwDgi"
        "HglpM4WNV89sHKVUmQQTRKgPX9IHL4qI7JRL0su7+//ujy798unpgVMPUZNMX928+ZdXb/zTd3n7HPPEJU0PX5Zk6aubMmkZBdTcT8jhrPPfgA3uXcGcGmwq"
        "nNfkWfQunuNX9jbHyJuhm4YMnWG0cw130qXjdv78sXUsKleB/oMK7xl4GBIlOv4VNmMlB2+xUZFE+jcZ2KzrhiXCNFIf45B8BZd7tQ79TICKiODKyfTgKQic"
        "qNw5P/nBgw/++6/snriPZwtv74cPN9138YF/55XTnz/11T/4i+Wz73Se7NymR67Y2Z43zjAhGwetccnqsMca24lxtx0l9ZMSbjBVVvf7RpFnNvnuUStJrA+1"
        "1ujX/9vGO7PXI8cBoEaSc/w5VHygz9Q18hOk/Rq6wn5Mplovj+JeK7p/zGt70BOUKBk/d2dINpKflEkvhbaRLoUqkPt+qppv7HR++BIUMiv3dvL8w4/8R382"
        "P3LZbpwzlbzV/zDRbtw5eerBR/+Tf3339ANMhmnCpPPDVzCpQPuDMVK/KeOY1ybcpWt/2yhErpNHSswL6bohdA0CN9pbe4a979B7hazsgxZl0F0TWqfVmyMy"
        "PEA3UYP1FGjp9rBN2oSxQ7i2dpz54qoA4WZavqJodlts7Fn3To7p6X7yZGAZBSznT/TyBb24y6D5fP/Fh/6DV7CbeLbIdGAIBSKT2p3z6crFh//Dv6kXd+Vi"
        "unSiVy70C8f3Rxwtx0eHQxOZKiP1m3F0j/HJ3UnUaGGtNyxtUL2Oq9cfaw/L6gnS9BTA1hqvJLua7agn2Ur4tiKe4ww3Ntv5zX6EspMra5Oh9usG6KJ/hhUi"
        "zsEsvKdoH6J4ic4Ezr5CoUD2EFCtt1F9xqSYpum+CwJgUll4+V99fnrkEs9SaX4c+afK2+e7px68/Ld/xH3KjAq97yJKhey8qWBjCun4azcGQGU59tkr3/8s"
        "8gDNYXTvsP2vEg7yT3lu1w6gldZlU9OQwtUnVoOhgVfuKY1rhK/Q0zmw1v2AXeM1s7W121eOtYarqnpeTedHGUbcm+tCqFY10iU7p7z6D0CgJ5Ne2EEhhunh"
        "0wsvPcazJNO9NbtU7Wy5/OvnpvsvilFEcGEnu2lwdHRJ6Iry4arkfgplLsBamBLoZI4wLQRQRNVz0T3DtBdBjRybU3TV3IZnH2atE0fsg2XBrU+TGHI21Ty+"
        "+v67EFWvAjly6eROKN2UKU2oFKNp6USJUZUmcyFYoaDP5TUb/yi3RI3USufgNMHFYhdPi/moCGmVTS4iKtOUJzSK6YsKVKiCSST/QHC6092MSWyfTn74kN53"
        "gbf3d3cbzTRTmh66fPH5R2+99rHOE0R4cZf2SUSs5HV5JNUoIkadOUHVDJNjh7Rx0notzWxuY52/MrBAKP7yIUtIgqtmWDQkDK2fIyRzRUsTgWWgzFojfQDI"
        "2e+shU9BWzIzhN3po3Esey1QnE+dhcjtA/iBAE9E8xbUaCXuv4XgFaRjOgzgIZBq6uIa4Q2ghvsm4Fp9giq6myuNDrsnrnyPgfnWK1DsnnpQfv9RORDz5FiV"
        "HKAbsud0jgsJjzIKZM6UGojluUWBighg5RuU6ifjNVY9iCXLj4niGSH5aYPUxSjNCrUp0/z8PAVciVhREpADRl44IENF3cH3EpbqLFkvj1qwbGZQAh2s84NI"
        "wlN1ilRPyZBaug3ASnBclc5Bi2YAYHGQ/FC4iMqaQuuVC2L83vYholcu5A+eBaysBHSjsVCnzIpgkhlEaTSzcoUVmlHnR0AKwdhPBvrZoSFZW0MNrhYAYtWD"
        "NV+icS/D9Bk8k708URUsbefKBKTDucrbarYiIahWgpciG5Yg36isUkPD9kE3YN1pOiv01E/CoHPcai7ayYH1SDhIpelNqEwKThnSoHQ8tEQWqgioOilUIKr3"
        "rKNwD2wKRPt0BAmsk7WghCIiyI03dg8/8MSB1jZph8Hn+OUADnBps5gOYdALJnAY/F2J64QBu3AG0eCyTLmzgkVRoQS1ci5DIUJaviq5Jh1AHKfMf1yOtA+0"
        "WYlmKWUUAkNHm+Z4tISqsjIzIKJCpajoVHsrJetTgQiNN/cCfC/yVf5nN85a+CsU6Q4lroDh9YuPrA7OPjev2ldSu//d3bc8pQw2Npy4g+xgH3dGpPZ7tDaf"
        "AitMoM5A7QxEEdZBDJ8AUQuZt1pGUW1hoc0plGJZLQwmBmlZEXozVNhGKIbue8tGWPngYWIizPpBy6BnvdARMCXt3lFFJy0AnlLAgpc39kZOiFM1Dmj64vb3"
        "JhpBaDz/7JtyqExkv0Tkl7GRRPdbvyTZtNDcrKxrtXugC25kJTB5RpodImmiA+8jUuD4jK0nAkBkUviCdZpQ9GqCQBFd2yQ7B61Sf6oQQzIroYQKmpGSLE8W"
        "1BZHL5UxkJsqa3vdx2nE0KZuhR5iKo7ROdXeKSqnSROU1Ulky6AKVGQqXkQMECWAE6SPbsitJLPeHcttn33S9M2t86tfYJ5ISko8X0QoRgmHrYN/XBEOql/s"
        "10ANK56GO3qXTuBxPXY6vnE7ib4b66eMajsWNfp4wUEhBLdu79lB8yxdSjdCu0LhApXcSKqKpWTWwJVEMzM72UFVs9ZqGRik12oL3yr0UNyXgMuj+qh7RQDO"
        "z89phLbKn51tnY0jJUJQq1kombvzU/Yf5EK9KTidRcnrZzdf/+zS33wat/Ns213Diemlizf+8dvL17dwYZaFdmfPffKYhp/xck1S+HFQzxjMWdnsh8la4UoO"
        "kl2eHU9ig/TSpDMYqNZhfrfaRq+O87HUCX/rN09euDDXaCY6oTl3d17Yi5SOxOcLwgAka5ibCc3MFHznj9e+/vo7VZhBgTrF43V9/FVEjJUI/NQLHCid4VBC"
        "fv7zn186vWhspkGfO6nCzGo0y/+t6IPWH6FdxnJfTjpsur67eYv7mZMpcdR/GHFxt7/27Y1/8i52syQTin13JtboAkAdk2SJbUN7GJ5cDzeaPw/RBIHmF2IO"
        "xWcQpB/pc6d+m6ObcQ50un7rkhh5stP/6u/9a888eeHOeUkQg8Wz3zP+6h5JCb+KyJLk/vvkv/sf/tl/+9//w/uvXKhAHPIoDThIeHBjJtr/v1a7yB5CMUGX"
        "tDz22GP/5X/x905PdUnu42X4la7RUI9ykZYVM6GJmVgSM9jC5Qt8u8diMCR8dH7tz6ffJZjysMBXMlzc2dny9T/4/+zWOSA08PY5b57l6SKXh9aJq9pDqCw0"
        "c3mDhsk5KWHFUf7gWIPNLOiE2Gh9QM0lm4jsH5bwlI+K9jPpxeRqwiEid86WW3dOzs67JX4Py3C9Qf/EZBTB3/jNj+678v8azQmiCok4TE+PlsT+c5DhyC+h"
        "CkB1mvZ3zl555eXLl/XbbxNU8/sayWC1ROhu5wEps2IiZmIJJiKnmG/jjggT7Gl57N+488t/evHN/UWTc0qycZp4Ur1yYfny5ld//y/Or36Fk9nO9kKmr27K"
        "QuS01EQosDpvWYg0fVQEPW6tNVWzcbRPDpLapp5YpO66ckZQKGTgJXcU0ukBi+vb1hktH+zKSw5d+BBF4oieH/EeeCSe3Z0fOSnOzvn8Dx7+0QtPvv7m1YsX"
        "JtaMknDTRhuiCYFB3YTpmiozoPn/5nn+7W9+bQUC6XISazUveGZLgVHz5El5iAkv8eIe6QZuzzIt3P9Qn776/7312u7q/a88JZfmMCFEse/u3PjLq9/9P2+l"
        "b27pycx9gsjy9a3sNsQsWEaebWAvMFDGExypGMOcprRSlmwXVZiK6zG/2wRGhmBo+rKnIK7WJqOI8Ejbrz4AjjMR0l9Gxilj1zgwDPsjzXjlEv7mb370u9c+"
        "yI1QiqFKDnk9EGsD/d3xhbjaZssLjqnTkuzxxx//yY9/fHYmquo+SVBsiLozVWuiRPyyikBERcyE99slU7uFs4lKFfl2f+sv/ij/4kt95sr8xCWc7kQs3Tjb"
        "f/yns/e/XL76DqqYJ9mbCNI3t+3Lm22uCVYa5BBXybqP1xRf6hmGHxUWyExPNw0jDZsXJSla0YUCB5Uvz4iA0WFKHEjtOvRwPFxHV64yctIHPIeRbDI8sQ0p"
        "n+/lb/z6xf/xf/pHNbIUHfOsfuk0JUnf7emiJ22S0Mtz6TRNZ2fnL730swcfunDjhqlq/yQispLErbPOEIcmKMVqw6LSwuwhu6LQG3JrIlRVdzO/3Z9//tkd"
        "plKFpUQzmQS7nSwp16vp65vL5zeQNfuNSGxhpWambHSFqgpS6rdeJ7JVhwLKLA704IbTdqgFHbuUXrKOFEdsJ0bWLhklPwt9Hk7vo495wmUSEu1AwtHf+HX1"
        "SAHunMkPn3vkheefeOvtj3Y7ZeFUOmIGt0ZX4qBJo4ko1MBiIDr95te/PPRJBpFKoceJegVUpgmyHosYRA32oF0+Ed3nodckMgO7WQmzJBRRwJKlJGZC4e0l"
        "fX3LbtwRoyTW/2Yrcf6j6Ha0HKGnfNjQdKKsu890bejWgpLN7n+bSa87MxrZh66QCq3tNrXpaBsjGjUElFUqesSRcDCgktHb6UX82a9e3Kc0KVxkGNKwUTvL"
        "uQ1pqFdOlVQ1pfTIo4/85Cc/Pjt3UktsahuevxakOWVUkof2H1WBUlXkkl14nA9cvDXZrb0md6aTiJGJshhvni/Xv1s+/hNvnIGSLQOJ1X/0orSIhDKqjpXP"
        "kLVZNPLVVASzOJ1UuMgCh2wVX5PbKHV6331x+uUAtCrfEMd+qjy15SvQJWfo0aEiMMOY0j06kkFBvrygYL+XP/v1i3//f/7HxkGxnuMsAsMwHVeKJNkQVPX2"
        "7bOf/uRHDz986datPI0aP4mTxhoEpJqOUy0dJO9CUmoVGynX+U7m3W2xa7fsFgx7gkSylLjs7Xxvd87sbM9kWdyCZrJQSEnCRDGhCbKJWMXUWbrkne5HbO2c"
        "KJs8Zp0k7kLw8i0I8pK1Xypef2NDrmGcXpy0apd5JlRh15bK0IPsPmyvHcmRjGSoadsHv3MuP3zusReef+LdP36ym+ckNDAlKrK8T1vS5BXp2TXYa56hqvM0"
        "kTLP8zwvv/nVL3vLaQgoGBW2RnllsqED6nxyBqlKQ0BURSeZpj1tn8wWsQVpkbSASVPOGSqXL4PwTUwdVGUXoTESBmtq2px0Is1aU3lDBVtmS5mc0agYWpO0"
        "yuSoJTGc8qFZ+25xBpQbCyvMrHxzKFQ05xw0Ws2QqpKTH70+HlAGR0IeMCARiqRk913RX//ihTfeunqy20WeXKY3kBWgYIWp2pyWqlCgPehiv18eeOCBn/70"
        "Jz6m0HeaxplypwXkBNEcGj3EYJlEZ1GYcCGXkkzUrgCZjHnHViItQSBmXEwoTJaZ/yDN6mAtCZN2lDujLqAnoyqDkmRlgrD+rxyxvDMtP6AcwHKf+5fqw8qL"
        "mPuvu4el62Ht90A4HSMFwwmWuzmS8MRVRiKC/SK//dWPLpzsUlP/aaRZNjEcK2RXa6TXTnxrLDIAZ+fnL774wiOPXNmfl8SdKzqb56vkwK81+3NLbvLArMs8"
        "qFP/mZAgC7N9cG/l5zy127bkG4mLMd9OtGSSjImSmEscSY7U2wWIemfOCSJ1nE7jQEoYHZAordR4yPFH/MNcE7BmRCUJtdUTx0EY8gBocQ+Z6ZBqDJ4DwNmZ"
        "vPD8Y889+9h+v0yTIjLHnY4mgaBe25tt9T85FP7ql69MUxjW2xYpcZMVwkGou429QQkwp6IxRSUkESZIIvlnIZJI9iWJSC1RpaSae1p58fIrPf28SJzWeZqc"
        "JWhNS4OctnrKcTjN3RTaJkQr2/BoItUIaX3+gFbEuKoFsj6l77LrRQ3DUOGBjOGujmTbgFZPTMkuXdJf/eLF/T55OteguySeDzdQpEopi5Tsgfvv/9nPflZi"
        "isOAEdsycHQXRKwwJwulgmCmhqGyj6GiSp1EqllUU1gMibJYswwkFkOxekkm0VrBSlGAKgxqhF1XqAqQVVioEkz6n/zlTmcN4vZW+p2MDJzKZi7R2YyTLAxD"
        "b7Fsdmq694ZhHDGgVTHsnoglR5YLu9L08VqfwxiHXwDW9tQVt6Hn+/0LL/zw8ccfOG8xhcFVYNhd09wG4nYSKfZR+x1Qyf4DmoXBsipfdRvdSkyQWH1JqUdg"
        "LD6GfSKsWUZOGUFFbUpjtWnP+ZVqHEO84Ooch0u/Jmt0oYluKWZJ6Lz/kDb0Zo4O1ECU9oLOPcT2zV1BsKF23Shxa2R58YdPPvv0Y/v9on7nwGonDyWOOrpS"
        "DAoaf/mLl+epU9YP6qYxCsg31MHhINpW5LGKxZWrFiqiLT7n/KAaQUG6UjULI6zEpmIrNZqw9VDKYH/d3NhmNMVNYMUfHYZcpKTs8br3OUfL5zvNyCrAZc6k"
        "as7jn1Ie40pvckwfjwQUfk9HMnbw7cpl/eUrL5wvi6oCq32bcAFEwobNdgAt8b777nvppZfOz9cLHlc7SKpKa+ZBt4ZbjzhF8LKaSMtCyo+AgEn9IRKLC2kz"
        "hOVPqEeX8HlGfcH8K1qu4wJKmNJsyUb5Pw4gJsNG5+hCKP0011HYmK9UtxHnIm1IZTiYXZPfuOfataKfDD6GB/tw+TJdkvz2Vz852e1qDxl9Bh4DFT6ITRdW"
        "l077/f7555978smHz/dFKrN3pmO+6WkhX371tVugXNFDAn5krJgISi5ZrQdtorTYRDkJoMCA2jqBEcYaR2qoGi0DWVpK3JQ3mpjhuBo25xzOJdDnE054tfgG"
        "v1g7/ITJx2LDURS2u5lAdejLw78XCGYm8yRffn37m+/u6HRPjqRElheeeuapR/fLojosYu+7IPoMdFy0DGgy+8UrL+92YjYqnCEGlHbOl2X57LPP50k7mC1d"
        "/LvPdlOaXHhOODIfmS2m1IONmm+ieA7Cahrhcc/mPFp27H1GmKNdxxRF5f4czkM7c8UkVsSs5lKSDHfuI8LENh8r4zAt6Rg2vvSQu4Oh1Em+u3Hno8++3U2S"
        "tY55FEUVkWWx+65Mv3j5xfP9UjnBzsljW9m/OVuSly9d/vnPX9qfezHWwzME5KTy3Xc3v/r6T7td5BnUPVnebaAbFsoqXgIUpShLXYOWT5BSPUchxjZeoLiw"
        "EqX2swcsFWwZ9R/z0CEhtXUpO6oq9EnrZgrGOGY9OBi2h3VvYX7oXryehxsqWgeUTUeSl9f/8epXPateg2DjE5GS/OZXP9nNc1+jDmwsxy36KvDY+f58ee4H"
        "P3j6qcfP9wwzwjywHoyym+X6F1/eunVrnmJx23YNC9VTkgV9GNxTMVrW0tsiKsUg+j6NltiGgcvuMPKMv29jSFsD7YUBmr1ul7J06WQ42U6DpSaVtSoJWKKF"
        "Vm0rdzsk2ovkUVJuyw7WIJiZ7HbTHz/86tz3RY+WNjmy/PiFZ5568pH9svjdYzIss1tpa6hOZunll186uZAV07dSDQ5LGjmpfPjxp0ZqXEzXraoy51B71e3U"
        "lnGXrpPVxjkgVlMKVlkbdnJXL1IZI0XLQHv5OjoMb1RaUSkbz7pwBLLqw9iRD5OhYKnZRlfw6QIerqDtjsTEZSXHwNBVymkmF07mT6998/U359MkxrtEoh5Z"
        "7p9/8fKPzs8XVRWnDNR3qrMtVe9iPCRPL57+7KWX9vt1m2p78Z8KkslHH3+ym+dBrxtREbggVBAtKSUbvll8Q7EANIOoy768q0DfsEq3RlCKhtAayehfWepi"
        "ed8bHSkXFbFosaPd2cOKmMfEuicIZU4HQxvO0Wtgr/ARJ0UOgqEyMgWNcrKbv/n29tVPvt7NdUfKVkAZwA9L8utf/mw3T3VKyfWd1YmvSGjILvvlmWeefuaZ"
        "J7OjOrJmsst2TbhxY7l2/fMLF07K4Yn4qSLK5LSUs1URLVlofoLNJmTYkLYylJJ4KupWsPKS40Z6Dwiuco4OU3rCjo8dEhIRxrDSTccY3Y8rfzqMRnJtkaEn"
        "IncBxesUhkyTmqV3/vi56rYdjIwQCqBnZ/LjF5994olHln1ShZuPzkJapdIXF4xVdVnSz3/+84sXYWZ3DSi5IzDPcv3zL7799rsLuxMO3VonwKQAonqUrMpB"
        "9/qOPl69jF8iCjQ2xNRKnxIYa+IB/7YYi5RmlrmU7dAF3bqQOmlotdawLs2TqyvrbsaFJ2uaPnk4g67ZF0V/vEKQ8B5AsMEfAJgnfeeP13vrXEIkWmMkIrJf"
        "7IH7dy+/9KPz/T7PE6AvqJOwubVewKRcuHDh5VdeXpbQkZFB07yHiVKqXP3ok/P9fjdPvv3m53tQpCPcHJ1nV7DlJeiiaOINosUFrWVISzlbUtI4YBJ2NTLu"
        "Cl5t9ZsnhVDR9xkjLh73iktgGGrFyHhCH6Z0ZR4mrXpIeZhci04WVFQrgchpz65r2pEC2BNMOb04f3LtT1/96eyB+y/s94GbsPZA7aMmym9//dKf/6N/Nilk"
        "nsyEBloyrdvKaxqvqtM0L0t69tlnnn326f35gYSDGy4hJfnoo4930zRPU5z1wiFpTDj2DUSmadrN8zzPtNnETEGFJSWV+cIzq2NFoqa4x70XpE6TCDWZGzUY"
        "JapnS8mMYVV9aBkNFV5ZvZTM0DUM2nQcorxBG4sWgRhFyUwgUc2jTiJIEKWlzkdljMLr7QT0igHYzXr982+ufvTln/3q6fPzMmy5zfPoaJien8mPXnzu0Uce"
        "un79iyzsYfUT2CDsSxHB+fn+pz/96eXLeuM7m1Q3a9fh8E8Tbtw4/+TTa5rFJMeAQnFT4tKlEOkbMeXsFypM+7WQcGrqT83oeTJnuFxtxPSqgJkwaGYMSzoj"
        "P1LLQ4rCjXU5mPoRrLFgarCo1J3+q5iV72COKxQfn99CKuWnhZV2XmTtHlalhxczzMahKkta3nrvGhCoxTyKpu/39uADJy/97MXz871W/MnhykESleRut3v5"
        "5ZdTkqHOGFMNds2a3SyfXbv+p2++nVRVVdaWEdgBPLS+NeA/jL9K5HELHPIxQiDhhpfS7A8btGBFezlKG/sdDqtg32fmOBwMlWqnFjGSg2pNS9YWv9SdqD2B"
        "Daf/0JBSYLJRSiKuePf9z+6cRXbFIKG64iob5ZevvDQVOTc0XnoN3rWEVV2W9MQTTzz//LP7M1FADksyuXPJSeXqhx/tz/cKzNM0jD1gtYsFBzxRxySGzDGo"
        "W7Y088A/8UiXQloJU5d9biCkqgESbZQcoScahumEEQRzOBhdn6U2Dem7cV3WuOHx5uXqNkGwNUjqKF4KkVnx6Wdff/7FzXkW67r7W8ygHlT17Ex+/OPnH3v0"
        "4bSkogrqGpJVdAOq07Jffvazn165MqdkG+XGqgzJZ3RZ5P0PPlKFkFNPe1fS+xseaJQb9p4M8QYkQuOHfuDLVNdFkmo3MtbOUhFS1/XozfR+dgMzo57vEmWC"
        "pLUFb8GAkUighDnFy6bTyO/HCCRLd0hVvrt5+49Xr+/mQkrcjESDFvOyt4cevPCzn7243y8FVM5Zcr1Rj5rMu90rr7xsFpgf4GrBi2PQzxO++fb2p599Nk+T"
        "CDNnfVTDDbrBkYBK+iapeOQKsUIJHkW3rGQL+4o4qZs0cM/NwF+EOAdovMHbLgR4rKLKzdZ/rjHbO7o1ZfENuajjybuCYKtx2VytTArSzNLb733CewPBvKn9"
        "6hc/LybhwNDiQlRzTHnsscd++MPnPfa1JorGLIG7WT759LNvv70xTSoikw8rlEBBC2LLbQBpiCt9hFtWJiIR7qz3F3WpGjLUwxgZYyuqEl6wHT2kVoSUWwQw"
        "DrGjUX4smg6jmLU10kHtzFkPInG/ayATHQXB1sMpUnUvpgmWbDfpe+9fu3nL8gjMJgg2ZKYAzs/lxReef+jBB1LKkaU5YK1mMi1LeuGFH953/y4thrtJuHml"
        "i/ffv5pSEeaa8nRQxcg3mR8bdEUPk0dUQ6IEvwwoVh32XhM13HPlQAzq+Yd2ikbHQDuBL0Dp7K0QqUtL6R8TmO1emWlghPTebIHgXKKwxjQ3sawmYz5NmixN"
        "s372+defXvtTxtF5ZEzSlQX7PR966NJzP3hmWZLqVNK0wp7r19BPfvKjzQpinXxIHUE4P5f3P7g6qZIJwrn2ZENi5QioTfIW49zuOrfQkJn2BhCcOryGaIKt"
        "fHarRx9jkyrHZqxRIomrnsLuTkJJ4ogalSrG9kRfr4o56XALnknGyLIJn8tKyEVKWEkKuXP7zjvvfTLNYp0lcmy4QUSMnGf5yY9foNVWW+1RVb0NXr58+fnn"
        "n1+W2k3lKqCMmQfnGV999e21a9d380QzFUwd3l/NO20VOxv0xRHnBiLJr22n3WD+rYmAA7TqDMV1a8vcyjAu4CaNQkVqgU3oRvxdNmoRJg8sIdegH9srYwYq"
        "22j6OAcLmbLilpkI//DORykNYNJBbnoeo12SvPji8ycXTkSk+IviMHTSKS3p8ccff+zRh5d9hLQPd91I7ma5+uFHN2/cVGg2u0mVAcBGZwEe1qR1xFZ/giXG"
        "CA2NlXbdI5Y2GPvynSPY/6gSTUcbXNGbLOt+fWQKNqwiZqCe9rFq0wewxAJXmS7n2MpAjwynFGk5M2Pazfr+B5/+6ZvzeQK5Pew0ZqbA+bk8+eQTDz/0kCWr"
        "6ZiUskU1JXvuuWcvnsLMNgRJedBE3n33jy2qZkMbi91xkxjAbaBj1UPBmoERwsfW4zcpom4dy9jHz8WKOnJ5pVYwDA34dISNIxiphAPTpzMIHUrWihrx0ae/"
        "4Cj9dqSrEj2HZsh1mvTLr7/54MNrmeB5qKuyGnbiffedPPPMU0syX9CW/0B/+MPncaB2xWplIEWmSW/dTB9c/XCepwwKK6Qg7mFmihHJ4CHLWKlHbaQRjVX4"
        "L/czGqKuTMGBV/T0cRspXsGj9H7sMPTmY00H0xgQkXEN4wFqMccSl2RWLDXSINzvlzfe+iD3So6ntM3yjJwm+eHzP6BRC8yRNzWClNNLl5599pmScGDbSYT8"
        "lMyo+RdffDlPk2QJetScI5xyrPcjebAcASENeGhXJutbW9rI2rDQpT+gNmzVoSPrrEV9bTxXdAtdN7JJ/TiBQPQlwRoZOhSECsytnW1KQUVKra3SaNrKZd+G"
        "Z4JhI3NcV6TtTE+aBQYsGacJb7199fZtqurBlDamMjnteO75Z3e7XZaTLII70P2yPP7Eo4888vCyFxUcTzXQORx474/vn53duXL5kuVFMOIUww4XO24z8ZCt"
        "ovOcSwmqVSEmLAoIBNUg+IDB+xRxwUF7IYpRV22IkTrK4BUkqvwwbuySwM9w+9088diXrB4fbYmIyaFS9sC4bDvBqlqbg2k368efXP/0+p92s7hYuFEb+9ff"
        "n8vjTzz+wAP3W2Ld0qdQTSk98/TTl041JxwygN+bSy2AZZF333lPgYYO5pcbGmYYFe/CqIvbPDOC3zJe7rFs6Rw2raCZxuRDxjK4eQvXeXEIaZiI7AUtJZCE"
        "KZ6504ccB1aYK4Ab8cfDXxYrHQt6g/cwHj3sDNepbGoymkJu3rz59jtX5534IaIjtbEIUuL9950+8cTjKSXo1Ke+BM8992wVbt2oXUc+GDlP+PqrGx999Mlu"
        "ns2s6fnrurdSl1RAxk1X6yXna1ZfPLuy6swpIovHPT0bTaWL4lBHRkUwTxPCQp26rivsEWSXqKzMBFQlZNnEDT2fY54yazfjjmH1XSP+tNOG9YV+wJFkY5on"
        "zaZeosykb771/t/9O78WGWuWQwP7Zpx3+MFzz7zz9ru7eTIrSmqnp6fPPvt0WrbZPdtF7A4fXP3wxs0bpxcvMFNeIPM0KdZRqfE5uCkQizI7qdM0TTpxmvMS"
        "ssI8NxTyg1KMyG+QTMNm8JXM6kD2IQ12ZMfsnJYlmTmVe8fuwbCcBaRMSoEki0snMX7HgThXJAShoKpNOtE4KWUSCJhSqj37uwn3rBr3EElpWdKST8+kePe9"
        "q199fefK5YvLckAyapWCmMkzzzwN0QzVQWRZ0n33XXnssUeXRTyFAwdbKmXA8q233k77PXc7sySApVRURwfLODA7OZygrqyTcgepCf8brQZlK0LulqxtOhMe"
        "3fXErIoreUvXsPy9Hf4RIfVNMvG0UE8ddXMoFDfxFsuWzjwVH4nMjcOEhWrHsNEDFpORZ2PVrTGbJ/3qqz+998ePdjsxGg/XLI5yjGWRJ5984vTSKY0KVZ0s"
        "pccff+zKlQsp0YlqHOHdyaR647v9e++9n2NKI+Bq02aWDUJP2/GxmeSGCU3pamw+gRhQiiBWuDHk6AONyPZTtI5DxhTSgWBVJ8s1XIbsgR4IodtYEGjlfqja"
        "398m7t2k7NHMcW0xpb5wLDXS0pJee/3tLrl8eLihicanRR588P6HH37IzPKOaKM88/RTu7lvmzrUiUUtYk9O5KOPP/3i88/naaL5q2VdoXBor23oAQUQTB2j"
        "WJ2UcssbDnXROpDqEDDt9J9uMRoIQYWC31shA3sj+pI+nmRdbSEg6G5WtvPUm7/pMNow9TRM2W/bwaYjYc6BtNdBZma2201v/uG9b79dpknteF+3vqAZT0/1"
        "ySefSIlQFcGk0zPPPHVkG86AgJEyqbz91tv783OI9KakiBUOsB9hkqAaxg2usgPXvXRqkXSMe2uBNcq+0WPTlmm6PeYqwT7C6lvlAFV5BhcjX6sRPsRLbmz0"
        "Y/ssk+viusmGyAGQsSu7XbuuKKVdBqZjbkazedZr1z5/770PT04kL2s61Nf1y+oU8swzT+baWCinp6dPPPFYy0bHnGOoOYWT4s4de/PNP8zTTA5xluPSjihr"
        "DL8vecNifB0bYfJI84mglh5tvYaxqa1nqRNviTNLEsR6Bg5pr04ZWDyNQ2qBFTYcJo6z1JtMsHvRve+FKn2n10Au+/1f/e6NIBIqmwGlh3YzeeqpJ3e7k8yt"
        "f/ChBx566IGUak7AbaI5ai66O8FHH332ySef7nYFNW9feTjrYHwlrlPFYe/hkD1IMIiGn7pe2jjr6+c6azTRAI1s2pBm+kPeqlnUsSVsQmsLP1Ex6TwcYWH5"
        "h9/tNsoBi7AQ4FH2l1pZ2kdWcdjuOXBYuGeAz106a+xcaDHhbje9+cbb33y7P9ntkm2M3Tb7qzChLIs8+ujDV65cPj8/N+MTjz92enE6u8OR/bVZZZC7CW+8"
        "/ubZnTuXL1+yZGFLB93qU7ac466zDb5XVgScUFYHEqKEuW1T3rt0/eCw1j2QibJJMahAjCvfRCN7I3LNVw6AEQ1jx7gsgmCBEVILHxvyj/Bgoff/cmiqMV73"
        "FAl01LJj13bzdO3a5++9d3V3kkP+dkDx2+4syX33XXrkkYcsGUSeevKJSf0y0SOTsVTFnTt8440352liGkgLh0jq9FvahxATX3+oRGTkgOEgqUc8AHoPjdyB"
        "8qE+/HulQDqtlahsb35uNrTvO7nQZJAEGuTxxwHJEQM9qBk3oKjFhixC+CbksuxfffX1vk54ZWdDQ8HMLpzIE088nszmeffkk4/TDhYRg/M42eHjjz/75ONP"
        "TubZ8oBWWNW0uYwBOMBV7gtw2XdDyQFNtxVtZ5DmUfERZMUuHsR9tAtOKkTnXK0g76fL+2Tbdry6CIn06zOy0DVdi21cPE2317qtayomB6JTPbKHzJm9e8m7"
        "dVWCI3G8kBxWssc7mec333j722/3u93ObKNCGcrL/N+nn3qclNNLp489+vCSIra97tG7Ztvrr79xduf25UuXWpFS24uUzdmFFeZ1pHETwgq0nheEddgy8Jb9"
        "ilu3yLNPMsG9sqjb7NqfO4jR9pa9RB8g3p047qAbUAiqG004kB7SME8VC4zl48Q+2eJ5+M69h+9oZjbPev3a9Xff/eDkRMxsI6CMOSYsyRNPPK6qD9x/3wMP"
        "XCnzbQcDStXXAe7c4ZuvvzFNk1ny9RrclYPYjvFjj9u9FZdtrC/x3oSrDba6bcDTASv9oNyAhCZ+rWwLwUnXBY56XdHQaavhw/XbfH4Q1a4L7tm6cRywtS64"
        "zTHhcHzhu3RVxlGDfru9aWWTmIkwLcvvXn3NR5Yji55zTvrIww9eOj195OGHLl5UNvbX+ol1xSlNTk7wycfXPv7o45N5pllfCemqlWE25UC0OrIKCEMjTcLI"
        "ST+p4vOJw9Gk/jcApl5qMr/jLHVlYN/PDelrufxXK6l3HaykY264DkvZ4VCR6brsKccWQ96sTQ2JA50cKe6pq8JedDAyEXNMgyXZ7aY/vPGHb77Zn5zUmuUQ"
        "G4MiAjO5cuXkoQcfePTRhycNCzEg2+tESe5mvPH663du37586VJKLhWCq8EOpbQH3IZrlnVXQZcotJ1ffsVStY9DJVDovGGUU4j9lUwbYXf1FlgdTV/fVR90"
        "1UfHNnqHZaVn6tPPMFzpBDX9OqB77qpIGJBkNJEcWdI8TZ9f//y9d98/qTXLQSGvfGDM5lmeeurxRx95mG7wcTydrkc/Ke6c8fUeU1ojye2WrVcYtvOJUSh5"
        "TH69xtAwnDLMrWCTbbqJhukwAulRVDcOGSR4LMBWbcTfL2Kg45DGlpsrbluPrcsNuscwhh5rINhdZPAPeo76wepMv9DEKGLLsv/dq79rlwSOo+ACS/LD53/w"
        "6CMPpTTqVqwgAwpld4JPPrr28Ycf5ZjCsFXWMXo2ZX24PZQgQQ57lWfAw+TaBtfWzIzATYczL8QMBgdLnrlI1WWUqy115cjLcBUJ3f5IOczkyJiPlbDCvqJc"
        "aBR1jqQmlYf2aRyiHLtozbjTAwTFzHCym996861vvjk/OTmhdfIJDvC49nv50Y+em6e5KfhANhFMQmC03Yw33njjzu3bl09PU6lTiL4BNbILt8LHIIyxpcLQ"
        "zxwLcSWfqUzw6PMNKjJ0f/3SWHjuTd0MqTBXx1TKTl0oP08TsmzawD6sphe5jBSdinpyhdS2Enq//FwwTSX1cJo+UIVOjuyzgj635+sj4yB/oUkxqc+PCy1F"
        "hfPJ7qsvv/jju+//6jc/vX2LiAIKWPXKaXLp9KK0FUYjh4+9aKSo4uyMf3j9zd1uzp5aFF3IJn8vU11zhbApXerlMutdqtM0TdNEmyiikrIGGJFoZdU3tYDW"
        "4vSZttUcXGahqiI06CG6h4jMy35ZUoKb4sQoyxvIPvmTZGWflauIgz9s+Q7z4baJmQSmKpzaViumlLqSkxwEwdZryTN0npaUUqJZSgsrCwmAQSfK+dnZ7199"
        "9de//ekwYTaQMxCGncJi6a20gCQvXNAPr167+sEHk07Lfp/ZN22/H6BSNtYbDjXtjqaleSjPUvlhsrzGqynkSOuXA7m3vAJUeDA9zX0HI8ZEiKt15eFEbG+v"
        "c/2PVtwIhkYY49bpBpsBJcqUmUIr8Ayt7YNeK/JQNubrV3oFXm2mjMAgq4CK0dLJPL/95h++/eb84oUTM8GxnEMOttGdN8zEfNLmWd58/Y3bt25dvnRp8bVr"
        "q9YcNNtWDw9gyfDflaiXVxvMmCEIbaB/XW+KquuznnMZyIx1qXzZ22eyPZRJiOg45dzZxaQXOHeKlK5LvgY2nBq6U6Hst4fKQugJxodkF4LnkFHCRQJm3yln"
        "YhkNmz6/fv29d97LHfx7UFPbShXHFIsKPT+T13//2qSTWerwRh/p2/ATqxIaTdh6RUYnwlqOxvPd0PeJmkS6rewziBgHDUJ4kevakSncausSopFx7vpkjuMj"
        "FsbX6GUXgqK5Ywq2y7rtfguDC3JAqOkYpTQAYV3xskJ3TYKMtiyvvfpqv2p5lFAuB4qLIv1ZPuHJCT795PpHH354spuZHMpiLTvJ+5JqMOJRlXSv1uemhtYi"
        "PsD2XOSAnG5BZBqHsH0xrJ4K1IyltezDVnG27LZn0ajRyQqmhSaD4PdhRFFB9GBTZm/IUWjqKAgmR6YaPbYaFxXSrbilpd1ufuuNN7/909nFixfMuJ1SHei2"
        "bAsHkrsd3nj99Vs3b16+dJqSd5/DbDTu3ls5HOn87mpP8xSAzItk22hAMK/aWMFm0tFqBYoN8oPqqOvKcXC+AlMNsQiblyrsIRajQ+ALeqV9H33cupa1bO0x"
        "pvi2I5EoLegJrdbf2ixN0/Tl59ffe/fdkwsebrsLXrl1fVesGGgxpfXoQUOY+AqL2LGuXdkXIAgFXA3jtqXHEbrYFHyK/XeN6zI2ADEBNuWgPNShztuTwjCz"
        "JEHBp8UIp5LuJTfCuOwgUOx3UNLFJjdmzQEEu/ty4V769sneUjJIyTnKGC0tLen3f/UqIhq21qReg6FxBK2cypMTfPrJ5x9+8OHJbrbG+3JXliMeA8Thfk5V"
        "vEfsqTIsu5dNeacm3dQDhPt1XMuloSvngNG27GWl7oLcsqefrmkFhxsoZWAK+fFaR6oatY/6lGaxH5TcBZTcXsl2idxqH/l/Rzcvucx0lBVBEzWFwkwEhrTb"
        "zW+9+eY3X5+dntbIwi3w7m5AamZ+7Obpzddfv33z5qXTi8l6nxlNcYgYi4+Nl2Kg2jWUHXE/tFsb1fvtw8SQEz4vlDMcfPfKF9K2cJZhXIlNvETjRIJF4S8b"
        "m/VVS5RBByyogfk2vcPR26i+UdbbOcgDgm6jwMagSdp5HwXRR3F/JmYtJzVL86xfXr/+3jvvnJyU/QobTTVukIDWpxOq+/McU1AclRVGSgQ6ncxKyH95bCZ7"
        "BTs09Xs5MPIqKzaXrkZq1xpAvpOyPduCvqlpc4lw2KPDwOwKmsYSl3MNgzB9/KknGV0rpppL6Jgcm1HgsMGpGrf18RkJ8vt5OMzSsvz+r/6qd0x4V0mFjY07"
        "JE92+OzTL65+cHU37/IrV9Q8vym6NThFyb7Nz0MRoZSFz1EkzCz1RFQai3jsrvU5FNlWetFRoeXQPh5pLfvWW6nUL7aawU311nhTejCdtlUyNB6awEBhX+fi"
        "xygCgqKofgjSY8MhSGNT+cmVKTbohWSPpBnpUQFhS9qdzG+98eY3X985Pb3YapateoRhJnS4jC2d7KY3Xn/91nc3Ll+6uOxNTKQDG0CFusAYPbhGUbgBhbVg"
        "Qg7LWRz7q7GLc7nRTMEQQoeEZlKJm7lkbHWNDsCXp19oG1Ly+j5ubCnMtAXpJs8QJjekBGN5uVI4TTkAWa8ujio/yTYIVqKSxVS6KwCUtR5mNk/TF59ff/ft"
        "dy5cqJFluzV6ZNEOVfX8XF5/9fdZi8yNzHjiGoSHSlb6jdTdPWy8L5rjCbpNHInmUU1Q/f7sJsgsmwAJOrxWJ9yCNINGBIlNODAq8gR9SCcQFTx5G6aNUqSV"
        "JCZhFQv7Gc2V0QhgHJ9R8+C8ROCL9NO8Lawkmllafv9X/2JDWGksIENu3JEA48kO1z794ur77+92M1MSs1WzBy21FG6qy630eKXwdyMAw2HSaWMAqZ7RrRa8"
        "rqvTGi+06fiseGJB+ieDYNY7ZJVazM4xzoGgsRNYeLMBXyntKo58P/hUoiKHJlShUVKegiFTRyvuAQQbJ+tc8dwTjsqIgAgNFDAtu3l66403vvn6zqVLF/OE"
        "NI6TwkfVL+528ubrb9z87sblS7VOGe2gKu20fgp9gxsuoKDJdKA7/QOTToRT/qndEXdnVaXdaqwE7rFfJtpU98e3ZOvlSFCmtigFFpe0NSnBcTXToAnWgXPn"
        "KnotY0xlsUYWFTATubtcgqymqIulWAkfdF2VXLDUVR6VG6bTF9evvfPWW6VmGeX9GAZJRuo5Ad3v5bVXX1WI1e0jfhAn7JB2Or+HlOY2GOd+XZdTs21bg2vX"
        "pcy1tgHrtr5JNhTQdQNox0Fl9N5bKdtIy26isoLSL/OAxL1yNe+CyLC0zo+do7xi243ZXrPvmEUviywgpUfEh+P0bP2t9/CUhKMklnUjHb4zS8vv/8VfDgk3"
        "xCuVySphLH3okxNc+/TLq398/8LJTpIdEnBcXadbqoP+zNPtb+oXPiNfFGFZV71Z/tWVserYMlr/v5JmyiObaCLKWojWe9Mq/V7umlWhbDVSXBPjsfrqe1Sx"
        "IiutIZ7GUYbksXURU7hNndlQs/qmDcuCuAWCbeuuMPfmM9uFCnp/nSlJ/uIS2oULu7fffONPX92+fOk0GTdF1sCREJhx2N1u+sPrr9+6eePy6WniIiiMqqq0"
        "J4h9TlUYi/p8rQXhnFMTmYSnS8TVHPnllAqIkiJqLA2QLq2iVUoujn0fmu0VklWJCsAGn4OF7LPs02IREsJWrlZMR6kisM6xvHsjqYkvQCcVABMmU02KWY0U"
        "7PbnfsmS3G1hijcXs7Ts98t+T5oti6UkPbtpSZYpjGqWbJ531z/99J0//OFv/Su/uXWTUGxwbbBOJKnQZS+vvfo7Jlv2i6XUBhFaggZBQaxUoMg7rtKS+qzs"
        "UBmhn4vKoQzHzhLTYrYkW6wn92yYW0UPoQKxxMrXQhg7hnd/xTjye9UNboMOQEEz1AnNRuL4+mdkkI+yHAfujMOP4na1MJFJmIwp7AO6BxDM7fwiLfXhmjaL"
        "VTNUl/ekQvJIy6v//C8wSoxXIEtWU6xV7+vap19+8N57J7sTM78xou99lRGu4apBw4Bz1MQZK7IPBq583V6OuhM5pxcqbe1ScceK2JNDfcy6KoHXb3GLniRv"
        "Z8ScS0DQZ9NtXMXVI9mB0q9v5IZgs5+CLHS6TPQCSTCJKDODSWgqMFCEtqSUlpSW1Ns6G2roDPdbSilJJtDRDJaqUpa5rgXq6sR8d0qC3Tz94bXXvvry1qVL"
        "F9KyADrodBWKINm4gpbSfCpvvvbajW++uXjx1JbqNqR3teMeRGZzsYzfJzMzT+Mjo00wjqswJ7ygEZa3U+caEXXIskmn0y1Yj/MN6Fw9sHMw8g5Pv/Uzlkpd"
        "XHYuFzR6GbYiDlM6PCq57mWRYFgx2xigtgJEWOnv+F5dnscx5F53unLf/Q88MJ2drfrwcWTBZ6YpTQ88ICcnF1JaJCWKh7/aqapIgWWVRJBpmndfXPv0vbff"
        "+jf/7d/cvCFZl9xNo2xOpOlult/9879UoEw/WEmvWXULIXVhJjsDVIwArly5ePGiNJIiZEN+dPAZZtOV+2Q3zxmvax+MLr/3BYAAkL4dcotlj0FtjCg0wf5C"
        "5fwXxHt2sl1ok35VHW8lhMuKr5NbnLrYWu2/KoU0iiL0bY0GgWDZn/9v/8s/uP+B+1KqOB00ructrVa3UFDM0oWLeOv1V3fTZLZkPT1/NZc1p1SCAqNWolIC"
        "IP/X//6/3r751Z3bnFSbENsGzkERUlXu3Dr74L33drudLfVdrGYbY6emiQ4RkLPbd/7vf/jnJ7sdK+PaCa3IQPtoEmSW7MIJrr7/8S5PWdKT1uD2s2ZujoqD"
        "TQePIBuiY73u3MLO69MefOyVVNjno2TkutoXik4KQbIU0ly4pEpCZBHKNE2FG+2WLvYbOimmO7fvZCK+6gzobrfLDfBKr/Wx3OkKJZ7M8+7kxCzNqmlZyrqY"
        "+mkcASK/USnTJp2XJZmxvoXCact7kb9GWgJ5eno6qaZ9apUCHH2tCeto2Q2eF4HNqnr71hlUgalXmpWo5xpsXbQDImlJNJ7s5mocHbv2pOVsg6qKlpCO5c7G"
        "apcs4J91LLGFDWf8cu6D0T5MYF3awMF/LbXsydxAQtjCC/Ke4XpQM3Kfj67K5SuX8u511Umgu3mXcQoAflQk9m1NSEvJ0lLavG1bAvNcE+uwj0AollqkNS67"
        "ad6dnpiJutQsiKL42SlmKnsLXl2vChEVzVdyv7RJCC5fuoSpQAht7N3tPan+gMXZQSQtBqElK26DTXaQawEHv4Vlg+KOnnNUu6c41qErounIsswi4YY+p9HW"
        "dbc2VNtBXkbaSazHBA5NwNVGLkoDpeEotYiCiXFZmHXHp3z4pB4Rt8FQ/N4r9lqOQkqq9zbhg/y1rfD3a6wUI1UpoFHSXsxyNtI8WaM7NN7s0PfT0jVyYldo"
        "6Ej18l18wShKSwtsgpIV2ukDB23HMfvwj0IsJbDMVrWVwWClTPVuRfmkhVDa4jHWdEeqtJ6x1EhkPW3tAavYysw6OQ9GRlRv7zaqRWUhg7Ud46dmDk56MA9F"
        "0uoUZTP//GUJTFZWCJtgythSmdYR5zxabF7lqNVIrCdYnfmNykVQgYkIU+575/31Zf6vjnQpuoTHuNkzXzdhGxcz2EdPMa8zURRDUQHOA6GJUCPaPCGc7ldF"
        "75hpDpAUSnnXoaWL5NoJxkARMZA1D8yVJvCrwZqJcExIRYQy1+58LmZzItEE4xjLEfbcsIQV9NHZA/N3Lo20oIHGHDRak3tiImGl2Eq+K9mn/OjH1ePgSmX5"
        "sgnPMTRHSJiPwbnrx1QxijwY2ERz+jKQahZ1Pq8moXDArRPNgaNI9lXdQjWI0BQwESUsbtoqT2gyPG2IDON8MHzJDZSZsSYkKgHnxmHyKjhuXifcRF/OOViV"
        "nPp0Qr00xhZiGWsEHDQSdtEMAZH+PlpRmLDGXQRAggI1EFClWkWka/2ptUDsijqU0JqD5Ak6tA1NWcUKjQ6Jdl1qsT9SoIVYDc0spPo+2qfN+lC0q9Ir2MPi"
        "zOJWLCLsOelaDKjvWwa916sAWwWSp/UiybmPefQ+OES8suy40PrQ9rjuBny49kMJ+aPPleMJhAlf+DGUsEWJNaMZWtrEwV0ktYGbQaFCgiWKX2W7dmlChVFA"
        "RX4OYJ4q1yeLmrxOC3rWUkWEnpm/usWEWuNM5XyIkNDywiolDGv1oR0Qi/zmtvHbFYV0yZv0VkqLkYW1US4wLb8BDbBjS5VMIve3ZYBo47gt2/C7AbEiqmAD"
        "msxWxfoRmzcof8u/NWWfcVB2hXB4B+3Z55szhAj7W6WS+SIuDNGO1NXKxbKrsFQYzU7LpvuPnnxU/0uhwq0vhrTrE3Ueq/Qg2J9lJSFQyfqlCpTYhxwEc+rA"
        "uByhVkHoTPEqkdCDRFVzaz+QEKmbp0DPoMtp0WgNEp0H6+WBckBQqOSlbFnvq2iqCByHwjOzEJQoRlI/6uzaJaEkDmGUrFG8Z6meA781we2bCUSNR531UwxI"
        "K7dEhdZiOw1V06UtdunhuXNWm658V1x2taXvb2XJcFYgiVmbqojm1tHkitNFXA9dZFayqC5qFkhurA0nui2TbQM5mzuPmAIqGA4wyCS4jhgQkv5yRWkrJev4"
        "WnSxg6aGf6rfCDboQaGJWMyVhtNhrFL3cXMpXVOaNLdmRLbUQtyNclwzfFx9RRG39OgZpAEElorLh9Yr1bXJCqjgpBIyBEsjt5YD0c2f0ulfVkyp2hRAxhSc"
        "TayxIbWt41mCoRtsLTZT3S46ThU2rdTzQ2nb7+iheooB7F8wakOgJWGOMRKn4kIntv+GCI3Q8Y8Zuzz57eZMJB1fAnJgurPvYjis2jLMmpYYoEBLtBGMmFpN"
        "FpGyhigr4Ks0hE1BlN49a/2nPtOhVfRmWJioyJprbh8WJJIx69Rae000SfmuJCzrfVgVL6mbaiWgXiU/UMjwUUXYNh/3vKKgNN191NeqB0Azy0YnRB4OalaG"
        "1exWpX7UXho5SJVSZFZUZ7RBCtlShOnJMY9PdLX8I1MmDCO8Xid16qeUxoqE5qqUXYgVwT5a+uQLQUBz9hiU3sUt19SBhO3WudVxMUjAtOMK52xPfS9OGFEs"
        "1CJPwmMhWtHLcjUVOLpfHRqWTcOsWnm2Bec4NexWyxpDGb6zuoOtVRc1cnQ3XrIC1ZpcNqRmGNIVmZdlWdKCA/2UdQSkqgCuHbNdKbnmEEUnipilaHCr4U8n"
        "ZYfKIW+1e5zuKnVmCJxA6ZWI5hrH+YDyCqwOtUpdwVJd6VaJDp0lFIfJ8iskSWmhVxlvSExbeUSUMqRo1kgG7v3yFKtW6BYxNdUXNajawmZHzQEj0LmzkEtJ"
        "baBiqfN5mvh0AK9b11+6LhJdj4z0/UaZ2wGW9nLYiA4rJSEelT6BJ+uKMHb0u5xAbGW6GdBOirGxU4oAAQ671xsMGIe6VmLy4pif4f9DZxZhkWOVc0JZPzu8"
        "i59qrUNpbsBkUOFweyGdETRj7lZdbtVypE1dw7nRFhbbt+Pwrp2VU/M1zWiVBkCrps35+XOcXPN0BGOY1m1AGeoYOza0oVY8RPYK0CJJxEoBxjHXcfpBnm8p"
        "HbKEIzIT8BPFo4Jdd8jonRpxdhOGGHrqh63N7xWUHHbEr7fG9wQbdYh9ENhwIGf4kA7O0sBT9o1fT+/t8rS5LvXYOUYZKVSyT9lcjJEVH+6ZqzIEBtmVrpbo"
        "pkU62cfoDcqlxdhoDzfqDshBeIqjYlUNGXEYkBs5IwZGgUvMW9Le1KClJxK97vdxx50rYPQsceeeW/boIaeVc2qtXQzrYQOiKj64dDa09kqiTCQEK4m9/qbV"
        "1CikBYHrW8GxGu9uXthdVE2QHRSRWeA3w/CuclmHIgtjo9JDwyx6cAyq73AazhxLpIjaYUPTwp/LMFKKocMkrmXaL+ugt+NRinE/0oqC3zV0hk3PMV+LJQxk"
        "JVg+/uoN0hu1ex2nD+aq//5qFQVDnNrfWvzbsiUi9tRdtS/z4Wbq9/2He6GiR5GIYfFyWIcZBhLhoBzv8zF+4zClHJcexCmEFqHpT763RawOpQsrg2qCP9nO"
        "vgcQ2ycCPbMeNMHCuq4yIRQH1FqSEabdHIKM1fxed+iueexfosfk1kMF50A5u1ezCFFevI86qo06ThAB2Jx46fNFrV2ADh6HS8y7f5AyXMot8DvybzgpZZ4L"
        "PkhJzC5Hr7ByGzGy+Hjhuuk170fUow8DrtFj+RLXxw7X8m9XS8i7xS/yku0qlFl9A5sIVWEmYO6irH8db7GBl21Fphok4ADRIVqvyEt1+QKGiBD5zBh9KAc/"
        "BJHobLxVYcV6ILzxSayi/UUmFRRxbsOfgz5m1GxxSGCDZdBDdBJLj/qnSH1CTFeDrtxgzW2Hea27KjjdzzyDBHapN+ewd+/udjB0O3E3qflNKwq1g7iU05mF"
        "X8c79gvgYkqoEbhpNCubiAMrY4R3lVCIW91uQpTbKFUwYDnxYdjYrOOVqbHlOeq0nHcYqO0G9ArMxz0XAFcTiujMv3YmOV7es/xL/MM9Z7CyUfUicKGd/iaG"
        "TnsIoO5Mc6zjWQ0rhpuYHGBIO7zwYs8bhu6lBLYE23kSWbfJB1vZWs3B6OXpE5RYNksIT6Pb6J9Wq5utPUGO3TaMoog966p2VQWoqy+Z7zHDWMmp4R5zT0dr"
        "9ah03J7tBoYBr39Fv1JE3Cr2zMpZOepw0XuRpGHBUTy1fVbZC+iscwjZEoV1r6kOwBqaYRIiCNxno9827WBf9HuiZRTsfEhBHK7ogdWh99ZG11jfIy656GMr"
        "BDAfjQHcFMa+Z2+S5dWmogZZZnoqOt5NhEJ1uoNa2OOdCVGZgrlHigqEs3SgKovGqu557NaxMRYyfaSvOWJb9eEMCwLm5n75rlZ5BRnMazuK1vsGrL4yJ518"
        "Wxsrv+KT0AH/qAk+W1wYMRKffPTWk/djYzEYgSCsagjPTWps4e454EpcrjcWHoDSj69cBYCzW99cvHT/7uQ072uV3sLwUsv+GlURmadZChOsUSODCOu66zHP"
        "Mye25i5ktcBMRrXNaZ5NLYjqwW//HqSSFIJpnky53mTjHIwKeXZ+Zzdf0K4UXdvZrS1D9wrZRZa2ddNqEidqLmsDyk+RyHWQoZTtVLTQpy04HsWtG1s32TlH"
        "7qGHQI54CawbbLFWKO3D/dnN3/yd/+xv/7v/+cnuQTI2UT107Oje+bYKNle9w2OmkQqcidio37MVHv3F6fq6LFGqK67I+NfNz1axZ8LJWPvHC0XBDz5+58//"
        "+f9hxklVdWKiD0w9+tDPy5QOYp68qk8RH7xcbo7zO2k5S62T06E0diil68BslIPOSTjM0buTue7s87wdypbbcDDoGiGlFxmgCKD7s5tPPf/bf+8//W9UxRbX"
        "FY0nYzz6q8M9nl1u2srBVwtvt/X6cuS9Vi9+17fLiy7+9m8euXXnxj/5q//zZHcFmXvYe/rakXLFOhfJ/XcOsWOFhp1enm4t55YYQEU6HTrKCLOFmhNeyZmQ"
        "lQ4qZtVJJx7uv4//8kefeIzsk1ONc1see/rn005u/unONM31ahuPfpsWR5sDkEY+vreTt3222Igs6GrRZXdlb7Szb1Nzp5nOPzXqGjuoetQWaTbpyaMPPYnG"
        "9SnSsS2HlVDTrg2l84P8AH3APFR13k17mpZVV56jDwl58RYkoUUsDX4ZWu/yU4RzC61bkyerWpX0bJUDSWxh8164eOXqW3/+9fXrjz39eNqLrj3HkUv/3l3L"
        "kWudf91Lf9OvcOPXQ7arIu9++MY8zVliqR63uugL6iY9x8pIFYCyPkWcU6n1SxHutsSmzCFoDNWttKM32di6/OU6gd/E7EIMgCv3Pb0si0MDGDFX0mW5lDKT"
        "nhZP9nHzcsF56P7s1uPPvPzbv/MfX7z0SJ4zQ+VcIsxqul+JEnfFr6fwuyRae6lV6jmByPQx+NbJxuv3rAJauTHu3RtLMyDcrtRWGoe39p88+6f3P37n7Q9e"
        "200nAKZJ0yIhdcUo3OYL7CzSRatn2plRDzSU5cyspjLZBJk6sVDWaGmVVkBmgk0oyj5hprWNm5JC3Hf/08uSgIOl7IBNT6oCSYvh2Hq5Rh6Z9ue3mM4lD+ZX"
        "+ZgDpUfRaBbKbt5Zoa23wsFpN3vmWC1n5nlnVqoVp7YZq6FGH4SKYJ7mPFwdtJ7H2+qEYHWaJqtMMPG7ktyOiywXcHF3SoqqTpOmherIiOJm1AaoA1Kk3bJX"
        "aF9n3ejXtruJNU0xep4HDip4FTZinjzvY4moswI1r5xlvQQ5SrvfrVd/kFmcsYfd7nS+dD9JM9s8+qFWrN92nmfa0M3yEgnhTAAKYp5nRxPEhkGEX0VE53my"
        "1JDz9X6rsRIGEI1Dx13izhBJ1kJWFfRXfy/mc8jQQER1ckxx8H9AzBymjo6B+5l7wZoz3hPQsU89LI9A6a1s2MeqLt2QiDlqRm5toNmSxY/gQM+Kx/mlqWzG"
        "YQZpg9Q5XUFOMDUOiGZElSSsTEW3+YlydlmQr/grFGI0mNFtovCIiNFdtaRm3ZzMVK0IgwlQH6ag0HNX+1jlgBhjXT4M5BK4FVk4sI3WM5PbdE/MOaIKIBzJ"
        "jU2WwcIoE/pCLgrmGDVwnBe6Je273c4NiHuVbIiD+W6WC+uOPOqotpvmxMBJwrYuSfzTqoPvGwzAyC/plNFNUmlokXHsaTn2BFZEvT5X75t7gW7GcbRk7OJi"
        "G2NFHeuVDU4MhuGo/uKUKrbkWVisXEzOkHG7MA+inh3OPbScatOYQu0sstqLi0gPcyxJjtSxDeYOhmtp6OPJFjHncCcozKaPVoUNytI4i4bVmh+vkeLYRfBL"
        "jvrO+jqvwHiYQk07ctXEwWgjoTAEGRkzVIfVry9p13jDZnT5/syO2ONxa9mxIUWPgW81iqmteeDrXyN+TKyuy5Xj2eo7OOZHfAvGhv+KMOhYXluUjoNMg5Fm"
        "tpX9B0h0ICW7HkmNRI50EGRhNjhzUlH0PqcnTt4p3z8f0dXYqly23wwHiYYdwq3KIlh37RH5/xsfB9sc0rtsWfT6ZxhMIxADcGCw9IBW8+CJIeNMObDx0RGb"
        "XZWfFunZCDT0waW5EANsMZZXZMTQ5e9nPqds5MZV3SZ88zKeu3RlD0WQ2McfevTYGlXlBknpwJXsXR3C5StbMWmD9blZwOEoFWggCm3m+V5bJzYtoq/CWlhn"
        "4HwMXirwEevX933X9QVRw5AvS6iRyDiQWf36akT+HuvW8H5av0cpi82mysY6kS23wo2tpn4oBTIaD6LUM7xf8ZLl60Cw4cx7oorN7mFNXcPWvS3jdT1r+I2u"
        "q418o9nFFGG9IPKQw+4bnxwZ1lkSxA+VjsyPlqlwm+eBrQ2Idy9lDzkU+JyXFIzh/MhuRcRPtT5O4XAPUpYyisNgm8M6pLs4kAVveoXVqeWQusmmBOyY3Ky8"
        "GjYXuAzmh2ELA7EixMdyJvKP2HorWHPG1hdG0+eop7HOtKGM/GfPcfcQPsYOxgzybvxT0KfDq3AewvCxBAKQlRoaNmLUZruJiLYRfTU2Tu3hHdIHrOpgjiJR"
        "xxFb0zfb5eHqPRDzEtmy0V6RISYxI7uvlglwInmlM8l745CGMpEchzF4rDaMIQrbYg04fj4g49BABDNcq4xrGarNcQnfn5Ixoq32eq3rWR4oeWQVuiL5XlZp"
        "8bFqAOLp+htLKtYjUhK1KoahrJD8urtIp/3kw4cesdyNoZIjSMjqox+4ouUgg34r88Wx+LQBP0U18LURbg6AAQe5kMe5DDiyg348o1uXxpAYiwe7XP1xwH+s"
        "UuWBibhiqVVama7m7WRTBHuuK3/9bhREveNOGQqCenJwiJJ+KNutwoATUQIljDE36Tc3orfSOOWQiKyGPKu8mVNt7J8yI3/c0Axo6z630P8t+6Bs1WTA6nhs"
        "SsTfZbzQ7+XY1sVxDzhMqsFQuRPAxgSbF/BkdHTzNKvIFCjK3Oq01CxFJ4VIqoEK64E3xhkEik6aB+20cxoKV3S1Brf8Ok2aNwXGve2bt8uvOk11liN0biNv"
        "NJBPp0mlLt3Y6L2NrbjSQ6s6QqM4TGup+GcpND9FHW02UFyH2yxrtAZ1iVV7OTfhtFJAtLkZ7Su/RkpAWyRLoWpTvhLZMBGFcHbXdES6KOOyRr+hzAsuVrlr"
        "VGUNxEuvr83xgZEcBqPo1rh3vUO3dBJYkRjbCku2dnMT4B3FrkSiACjd+gfCSZ20vk8b9cc6Je+14ajk6z/raocw3BC7f7rDdpqySviTe4W2riVW4tLnA93v"
        "ElfbN/3toRFFGbcUisict8QUclBxvTy4CKFaixXxNx+aWRXlGsO9/Z9lXkkV3KFjn9duZ6TdWlnX43VIJTiAci1Yo4BY2V2ZV1HnP6kTTSqPdArFpqZ5bQDE"
        "qifrS95ckloHESCGvGmAGJY7YrW7rCrqGtzeXGyW4zFIk9Ss1E2nHsOVkgy97o0UlUM6HGDghVZOFsoHKmt33YUV9tuQs4yidGthm7EWc7O66wFpAKsGYL9U"
        "gk4GDuDiwLhkDeOgmkciV0UfRkxmAwmFS1rjlbWFo4wwaPQkq7RgNdlHWVU5Q1eNG3j9IEkxluIHlvvJ0QJwO/Wnd1390+hfT2ThnmecVsUNj3zMw5D3Zr62"
        "xl4PQA083n/5ftITkL/eUZCjfIh7eQ7vepiHnbvcWJHkFyndTX1D7+Ur4Xs3aI/xw44cr/V1u/011hD/yq9zw2GvAHWOJrIFPW31SHj0y25+Bx7BCA+foO9t"
        "u8NenboVJm6ZCKsJ2UdWhuWUun0m+maC8QIN8iCrde1RRPTAdcZQkoEHD64cOTftcVzhoVzzgLYsJ7alDh/8w889ivOMr7ZyUi5ZvauT4bb5bBz5I97AmQXD"
        "XqPBIbdDp5veGIe6CXd3IZDI9r4Hkz8w47DqDK1b/dg88MA68zvYc+f6Wuf2KfR2wSM+7Z48Bza1wDdPMw+5Fa+xNihwjd6ibKR39/PA16B7FcWaVgPXwMPR"
        "LAgDSInDoCLkLsnG3ULQuBeM9xTTcaAzwkPeAkdGx+9d2GrTc3y/+DCWlmsX3UrvgJqtljC6zTR0AaXcNobt7+GGbg5Af7+cIo6LHcui100x3nuChi3N0vWG"
        "542tnBvvgLs3Afre1rt9Qm5ly4efwn8JBTYefDKbM3DeomNSzhSCiYjbND1+Dt04AZthiFvXNzfUtTdyiCNXzdAd41H9Bx4WBuGGl2DsrMkmO+TomcOY6PIe"
        "Lh8cMw3eg31wNLWVbCP7IsmKM1IG7Ve2LfHrPLT9yW/qXVkV9VghiG2aBHz5jbgW9R50n7wgsPBgBAGOJIRygJXDQ55jIwXhvZ1aygbUxYO5IYX35gp5dCvv"
        "EFK4nRlw9cjV6S9G0FOQtfOgN6aGC1Pk/we96o7aRyhTJwAAAABJRU5ErkJggg=="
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
        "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"
    ),
}


# iPhone also looks for these addresses by itself
ICONS["/apple-touch-icon.png"] = ICONS["/apple-touch-icon-precomposed.png"] = ICONS["/icon-180.png"]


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



# ---------------------------------------------------------------- HTTPS (optional, off by default)
#
# The dashboard makes its own small certificate authority ("stamp") inside its own folder and signs a
# certificate for itself. You trust the stamp once per device; after that browsers show the padlock.
# Safety rules:
#   * The stamp is name-constrained: it can only vouch for private IP addresses (10/8, 172.16/12, 192.168/16)
#     and this machine's own names, so even a stolen stamp could never impersonate e.g. your bank.
#   * HTTPS goes through three states in config.json "https": "off" -> "ready" (port 443 answers, nothing
#     changes for http://) -> "on" (http:// visits are sent on to https://). The page only offers "on"
#     after the device you are using has proved that it trusts the certificate.
#   * Redirects are temporary (307), never cached, so turning HTTPS off always works.
#   * Never redirected: localhost (self-update health check, setup.sh), the guest setup scripts and the stamp.
#   * If anything fails, the dashboard keeps serving plain http:// as before.

TLS_DIR = os.path.join(STATE, "tls")
TLS = {"server": None, "ctx": None, "port": None, "error": "", "lock": threading.Lock()}
TLS_PUBLIC = ("/g", "/guest.sh", "/homelab-ca.crt", "/tls-ping")


def _tls_file(name):
    return os.path.join(TLS_DIR, name)


def tls_port(cfg=None):
    cfg = cfg if cfg is not None else load_config()
    try:
        p = int(cfg.get("https_port") or 443)
    except (TypeError, ValueError):
        p = 443
    return p if 1 <= p <= 65535 else 443


def tls_names():
    """The addresses this dashboard is reached on: its private IPv4 addresses and its own host name."""
    ips = []
    try:
        out = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=5).stdout
        for tok in out.split():
            if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", tok) and not tok.startswith("127."):
                a, b = int(tok.split(".")[0]), int(tok.split(".")[1])
                if a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168):
                    ips.append(tok)
    except (OSError, subprocess.SubprocessError):
        pass
    host = socket.gethostname().split(".")[0].lower()
    names = [host, f"{host}.local", f"{host}.lan", f"{host}.home.arpa"] if re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", host) else []
    return sorted(set(ips)), names


def _openssl(*args):
    r = subprocess.run(["openssl", *args], capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout or "openssl failed").strip().splitlines()[-1][:300])
    return r.stdout


def tls_info():
    """What the page shows about the certificate."""
    info = {"ca": os.path.exists(_tls_file("ca.crt")), "cert": os.path.exists(_tls_file("server.crt"))}
    try:
        if info["ca"]:
            fp = _openssl("x509", "-in", _tls_file("ca.crt"), "-noout", "-fingerprint", "-sha256")
            info["caFingerprint"] = fp.strip().split("=", 1)[-1]
        if info["cert"]:
            end = _openssl("x509", "-in", _tls_file("server.crt"), "-noout", "-enddate").strip().split("=", 1)[-1]
            info["validUntil"] = end
            with open(_tls_file("server.json"), encoding="utf-8") as fh:
                meta = json.load(fh)
            info["ips"], info["names"] = meta.get("ips", []), meta.get("names", [])
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        pass
    return info


def tls_ensure():
    """Create the stamp if missing, and (re)issue the server certificate when it is missing, has under
    30 days left, or no longer covers this machine's addresses. Never replaces an existing stamp."""
    import shutil, tempfile
    if not shutil.which("openssl"):
        raise RuntimeError("The tool 'openssl' is missing in the dashboard container. "
                           "Run this in the container's console: apt install -y openssl")
    os.makedirs(TLS_DIR, mode=0o700, exist_ok=True)
    os.chmod(TLS_DIR, 0o700)
    ips, names = tls_names()
    if not ips:
        # Right after a reboot the container may not have its address yet. A certificate we already
        # have is still good: keep using it, and check the addresses again on the next renewal.
        if all(os.path.exists(_tls_file(f)) for f in ("ca.crt", "ca.key", "server.crt", "server.key")):
            r = subprocess.run(["openssl", "x509", "-in", _tls_file("server.crt"), "-noout", "-checkend", "0"],
                               capture_output=True, timeout=30)
            if r.returncode == 0:
                return False
        raise RuntimeError("Could not find this dashboard's private IP address")
    work = tempfile.mkdtemp(dir=TLS_DIR, prefix=".new-")
    try:
        if not (os.path.exists(_tls_file("ca.crt")) and os.path.exists(_tls_file("ca.key"))):
            title = re.sub(r"[^A-Za-z0-9 .'’-]", "", str(load_services().get("title") or "Homelab"))[:40].strip() or "Homelab"
            permitted = ["IP:10.0.0.0/255.0.0.0", "IP:172.16.0.0/255.240.0.0", "IP:192.168.0.0/255.255.0.0"]
            permitted += [f"DNS:{n}" for n in names]
            with open(os.path.join(work, "ca.cnf"), "w", encoding="utf-8") as fh:
                fh.write("[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=v3\n"
                         f"[dn]\nCN={title.replace('’', chr(39))} Dashboard CA\nO=Homelab Dashboard\n"
                         "[v3]\nbasicConstraints=critical,CA:TRUE,pathlen:0\n"
                         "keyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n"
                         "nameConstraints=critical," + ",".join("permitted;" + x for x in permitted) + "\n")
            _openssl("req", "-x509", "-new", "-nodes", "-newkey", "rsa:2048", "-sha256", "-days", "3650",
                     "-keyout", os.path.join(work, "ca.key"), "-out", os.path.join(work, "ca.crt"),
                     "-config", os.path.join(work, "ca.cnf"))
            os.chmod(os.path.join(work, "ca.key"), 0o600)
            os.replace(os.path.join(work, "ca.key"), _tls_file("ca.key"))
            os.replace(os.path.join(work, "ca.crt"), _tls_file("ca.crt"))
            for old in ("server.crt", "server.key", "server.json"):     # a new stamp needs a new certificate
                try:
                    os.remove(_tls_file(old))
                except OSError:
                    pass
        # does the current certificate still fit?
        fresh = False
        try:
            with open(_tls_file("server.json"), encoding="utf-8") as fh:
                meta = json.load(fh)
            ok_names = set(ips) <= set(meta.get("ips", [])) and set(names) <= set(meta.get("names", []))
            r = subprocess.run(["openssl", "x509", "-in", _tls_file("server.crt"), "-noout", "-checkend", str(30 * 86400)],
                               capture_output=True, timeout=30)
            fresh = ok_names and r.returncode == 0 and os.path.exists(_tls_file("server.key"))
        except (OSError, ValueError, subprocess.SubprocessError):
            fresh = False
        if fresh:
            return False
        # Name constraints of the stamp: DNS names outside them would make the certificate invalid.
        ca_text = _openssl("x509", "-in", _tls_file("ca.crt"), "-noout", "-text")
        allowed = set(re.findall(r"DNS:([A-Za-z0-9.-]+)", ca_text))
        names = [n for n in names if n in allowed]
        san = ",".join([f"IP:{i}" for i in ips] + [f"DNS:{n}" for n in names])
        with open(os.path.join(work, "server.cnf"), "w", encoding="utf-8") as fh:
            fh.write("[v3]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                     f"extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\nsubjectAltName={san}\n")
        _openssl("req", "-new", "-nodes", "-newkey", "rsa:2048", "-sha256", "-subj", f"/CN={ips[0]}",
                 "-keyout", os.path.join(work, "server.key"), "-out", os.path.join(work, "server.csr"))
        _openssl("x509", "-req", "-in", os.path.join(work, "server.csr"), "-CA", _tls_file("ca.crt"),
                 "-CAkey", _tls_file("ca.key"), "-set_serial", "0x" + secrets.token_hex(16), "-days", "397",
                 "-sha256", "-extfile", os.path.join(work, "server.cnf"), "-extensions", "v3",
                 "-out", os.path.join(work, "server.crt"))
        _openssl("verify", "-CAfile", _tls_file("ca.crt"), os.path.join(work, "server.crt"))
        os.chmod(os.path.join(work, "server.key"), 0o600)
        with open(os.path.join(work, "server.json"), "w", encoding="utf-8") as fh:
            json.dump({"ips": ips, "names": names}, fh)
        for f in ("server.key", "server.crt", "server.json"):
            os.replace(os.path.join(work, f), _tls_file(f))
        return True
    finally:
        import shutil as _sh
        _sh.rmtree(work, ignore_errors=True)


def tls_state(cfg=None):
    v = (cfg if cfg is not None else load_config()).get("https")
    return v if v in ("ready", "on") else "off"


def tls_start():
    """Start (or refresh) the https listener. Raises RuntimeError with a readable reason."""
    with TLS["lock"]:
        changed = tls_ensure()
        if TLS["server"]:
            if changed:
                TLS["ctx"].load_cert_chain(_tls_file("server.crt"), _tls_file("server.key"))
            return
        port = tls_port()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(_tls_file("server.crt"), _tls_file("server.key"))
        try:
            srv = _QuietServer((BIND["addr"], port), TLSHandler)
        except OSError as exc:
            raise RuntimeError(f"Port {port} is not free: {exc.strerror or exc}")
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        TLS.update(server=srv, ctx=ctx, port=port, error="")
        print(f"HTTPS listening on port {port}", flush=True)


def _tls_boot():
    if tls_state() == "off":
        return
    try:
        tls_start()
    except (RuntimeError, OSError, ssl.SSLError, subprocess.SubprocessError) as exc:
        TLS["error"] = str(exc)
        print(f"HTTPS not started, plain http only: {exc}", flush=True)


def _tls_loop():
    """Keeps HTTPS running: if it could not start (for example the network was not ready yet right
    after a reboot), try again every 30 seconds for 10 minutes, then hourly. Once it runs, renew
    the certificate once a day before it runs out (or when the IP address changed)."""
    tries = 0
    while True:
        if tls_state() != "off" and not TLS["server"]:
            time.sleep(30 if tries < 20 else 3600)
            tries += 1
            try:
                tls_start()
                TLS["error"] = ""
            except Exception as exc:          # noqa: BLE001 - try again later
                TLS["error"] = str(exc)
            continue
        tries = 0
        time.sleep(86400)
        if tls_state() != "off" and TLS["server"]:
            try:
                tls_start()
            except Exception as exc:          # keep serving the old certificate
                TLS["error"] = f"Renewal failed: {exc}"


# ---------------------------------------------------------------- backup of the dashboard itself (one locked file)
#
# Everything that makes this dashboard yours: cards, settings, password, 2FA, the tokens for Proxmox, PBS and
# Pi-hole, the SSH key and the certificate. So the file is always locked with a password the owner picks:
# scrypt makes the keys, AES-256 (the openssl tool) locks it, and an HMAC over the whole file means that a wrong
# password or a changed byte is noticed before anything is read, let alone restored.
#   * Only the names below are ever written, whatever a file claims to contain.
#   * Everything is checked first. What was there before is kept, so a restore can be undone.
#   * Not in it: the program (comes from GitHub), the port and which repository to update from.

BKF_MAGIC = b"HOMELAB-DASHBOARD-BACKUP-1\n"
BKF_FILES = ("config.json", "services.json", "id_ed25519", "id_ed25519.pub", "macs.json", "uptime.json", "ups_events.json", "history.json",
             "tls/ca.crt", "tls/ca.key", "tls/server.crt", "tls/server.key", "tls/server.json")
BKF_OPEN = ("services.json", "id_ed25519.pub", "ups_events.json")          # not secret: readable like before
BKF_UNDO = os.path.join(STATE, "before-restore.json")
BKF_MAX = 6 * 1024 * 1024


def _bkf_names():
    try:
        hosts = [f"known_hosts.d/{f}" for f in sorted(os.listdir(KNOWN_DIR)) if re.fullmatch(r"[0-9]{1,9}", f)]
    except OSError:
        hosts = []
    return [*BKF_FILES, *hosts]


def _bkf_name_ok(name):
    return name in BKF_FILES or bool(re.fullmatch(r"known_hosts\.d/[0-9]{1,9}", name))


def _bkf_write(name, data):
    """One whole file, swapped in at once."""
    path = os.path.join(STATE, name)
    folder = os.path.dirname(path)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=folder)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            os.fchmod(fh.fileno(), 0o644 if name in BKF_OPEN else 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _bkf_key_ok(data):
    return data.startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----")


def bkf_collect():
    files = {}
    with _file_lock:
        for name in _bkf_names():
            try:
                with open(os.path.join(STATE, name), "rb") as fh:
                    files[name] = base64.b64encode(fh.read(2 * 1024 * 1024)).decode()
            except OSError:
                pass
    if not _bkf_key_ok(base64.b64decode(files.get("id_ed25519", ""))) or "id_ed25519.pub" not in files:
        files.pop("id_ed25519", None)                            # half or empty key: worth nothing, and must not spoil the rest
        files.pop("id_ed25519.pub", None)
    return {"made": int(time.time()), "version": version(), "ips": tls_names()[0], "files": files}


def _bkf_openssl(data, key, unlock=False):
    try:
        r = subprocess.run(["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "10000", "-md", "sha256", "-pass", "env:HD_BKF",
                            *(["-d"] if unlock else ["-salt"])], input=data, capture_output=True, timeout=60,
                           env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HD_BKF": key.hex()})
    except FileNotFoundError:
        raise ValueError("The tool 'openssl' is missing in the dashboard container. Run there: apt install -y openssl") from None
    if r.returncode != 0:
        raise ValueError("The backup could not be " + ("opened" if unlock else "locked"))
    return r.stdout


def _bkf_keys(pw, salt):
    k = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 15, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=64)
    return k[:32], k[32:]


def bkf_lock(payload, pw):
    salt = secrets.token_bytes(16)
    ek, mk = _bkf_keys(pw, salt)
    body = BKF_MAGIC + salt + _bkf_openssl(zlib.compress(json.dumps(payload).encode(), 9), ek)
    return body + hmac.new(mk, body, "sha256").digest()


def bkf_unlock(blob, pw):
    if not blob.startswith(BKF_MAGIC) or len(blob) < len(BKF_MAGIC) + 16 + 32 + 32:
        raise ValueError("That is not a backup from this dashboard")
    body, tag = blob[:-32], blob[-32:]
    salt = body[len(BKF_MAGIC):len(BKF_MAGIC) + 16]
    ek, mk = _bkf_keys(pw, salt)
    if not hmac.compare_digest(hmac.new(mk, body, "sha256").digest(), tag):
        raise ValueError("Wrong backup password, or the file is damaged")
    d = zlib.decompressobj()
    raw = d.decompress(_bkf_openssl(body[len(BKF_MAGIC) + 16:], ek, unlock=True), 4 * BKF_MAX)
    if d.unconsumed_tail:
        raise ValueError("The backup is too large")
    return json.loads(raw)


def bkf_check(p):
    """Reads and checks every part of a backup without changing anything. Returns {name: bytes}, config, services."""
    if not isinstance(p, dict) or not isinstance(p.get("files"), dict):
        raise ValueError("The backup is not complete")
    if vtuple(p.get("version")) > vtuple(version()):
        raise ValueError(f"The backup is from a newer dashboard (v{p.get('version')}). Update this one first")
    try:
        files = {n: base64.b64decode(v, validate=True) for n, v in p["files"].items() if _bkf_name_ok(n)}
        cfg = json.loads(files["config.json"])
        svc = json.loads(files["services.json"])
        for n in ("macs.json", "uptime.json", "ups_events.json", "history.json"):
            if n in files and not isinstance(json.loads(files[n]), dict):
                del files[n]
    except (KeyError, ValueError, TypeError):
        raise ValueError("The backup is not complete") from None
    if not isinstance(cfg, dict) or not isinstance(cfg.get("guests") or {}, dict):
        raise ValueError("The backup is not complete")
    if ("id_ed25519" in files) != ("id_ed25519.pub" in files) or (
            "id_ed25519" in files and not _bkf_key_ok(files["id_ed25519"])):
        raise ValueError("The SSH key in the backup is damaged")
    svc.pop("_recovered", None)
    return files, cfg, validate_services(svc)


def bkf_info(p):
    _, cfg, svc = bkf_check(p)
    now_ips = tls_names()[0]
    return {"made": p.get("made"), "version": p.get("version"), "title": svc["title"],
            "cards": sum(len(g["items"]) for g in svc["groups"]), "groups": len(svc["groups"]),
            "guests": len(cfg.get("guests") or {}), "twofa": tf_on(cfg), "https": tls_state(cfg) == "on",
            "proxmox": pve_ready(cfg), "ip": (p.get("ips") or [""])[0],
            "ipOther": bool(p.get("ips") and now_ips and not set(p["ips"]) & set(now_ips) and cfg.get("guests"))}


def bkf_restore(p, keep_undo=True):
    files, cfg, svc = bkf_check(p)
    with _job_lock:
        if _job["running"]:
            raise ValueError("Updates are running. Try again when they are done")
    before = bkf_collect()
    cur = load_config()
    for k in ("port", "https_port", "github_repo"):            # belongs to this container, not to the backup
        cfg.pop(k, None)
        if k in cur:
            cfg[k] = cur[k]
    if not cfg.get("password_hash"):
        cfg["password_hash"] = cur.get("password_hash")
    cfg["session_secret"] = secrets.token_hex(32)               # every device logs in again
    (cfg.get("totp") or {}).pop("dev", None)
    files["config.json"] = json.dumps(cfg, ensure_ascii=False, indent=2).encode()
    files["services.json"] = json.dumps(svc, ensure_ascii=False, indent=2).encode()
    if "uptime.json" in files:                                   # the time since the backup was not measured: neither up nor down
        up = json.loads(files["uptime.json"])
        for k in ("last", "ok", "downFrom", "boot"):
            up.pop(k, None)
        files["uptime.json"] = json.dumps(up).encode()
    evs = {}                                                      # both histories are kept, and this is a line in it
    for src in (files.get("history.json"), base64.b64decode(before["files"].get("history.json", ""))):
        for e in _hist_clean(json.loads(src)) if src else []:
            evs[(e["id"], e["title"])] = e
    now = time.time()
    evs["now"] = {"id": max([int(now * 1000)] + [e["id"] + 1 for e in evs.values()]), "t": int(now), "c": "other",
                  "title": "💾 Dashboard restored from a backup" if keep_undo else "↩️ The restore was undone", "note": ""}
    files["history.json"] = json.dumps({"events": _hist_clean({"events": list(evs.values())})}, ensure_ascii=False).encode()
    if keep_undo:
        write_json(BKF_UNDO, before, 0o600)
    with _file_lock:
        done = []
        try:
            for n, data in files.items():
                done.append(n)
                _bkf_write(n, data)
        except OSError as exc:
            for n in done:
                if n in before["files"]:
                    try:
                        _bkf_write(n, base64.b64decode(before["files"][n]))
                    except OSError:
                        pass
            raise ValueError(f"Could not write the files ({exc.strerror or exc}). Nothing was changed") from None


def bkf_undo_at():
    try:
        return int(os.path.getmtime(BKF_UNDO))
    except OSError:
        return None


def restart_self():
    """Starts the program again in the same process, so nothing from before the restore lives on in memory."""
    def go():
        time.sleep(1)                                            # let the answer reach the browser first
        os.execv(sys.executable, [sys.executable, *sys.orig_argv[1:]])
    threading.Thread(target=go, daemon=True).start()


class _Server(ThreadingHTTPServer):
    request_queue_size = 128                  # a page opens many connections at once; the default of 5 makes some wait


class _QuietServer(_Server):
    def handle_error(self, request, client_address):
        pass                                  # failed TLS handshakes (untrusted devices) are normal noise


BIND = {"addr": "0.0.0.0"}


class Handler(SimpleHTTPRequestHandler):
    timeout = 60                              # a visitor who stops talking never holds a connection for good
    server_version = "HomelabDashboard"
    sys_version = ""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=APP_DIR, **kwargs)

    def log_message(self, *_):
        pass

    def end_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", self._csp())
        super().end_headers()

    def _csp(self):
        """Over http, the page may also talk to its own https:// address (to test a device's trust)."""
        if TLS["server"] and not self._is_tls():
            m = re.fullmatch(r"([A-Za-z0-9.\-]+)(:\d{1,5})?", self.headers.get("Host", "") or "")
            if m:
                port = TLS["port"]
                origin = f"https://{m.group(1)}{'' if port == 443 else ':' + str(port)}"
                return CSP.replace("connect-src 'self'", f"connect-src 'self' {origin}")
        return CSP

    # -- HTTPS helpers
    def _is_tls(self):
        return isinstance(self.connection, ssl.SSLSocket)

    def _cookie_flags(self):
        return "; Secure" if self._is_tls() else ""

    def _redirect_https(self):
        """When HTTPS is on, send http:// visits on to https:// (temporary redirect, never cached)."""
        if self._is_tls() or not TLS["server"] or tls_state() != "on":
            return False
        if self.client_address[0] in ("127.0.0.1", "::1") or self.path.split("?")[0] in TLS_PUBLIC:
            return False
        host = self.headers.get("Host", "")
        m = re.fullmatch(r"(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.\-]+)(:\d{1,5})?", host)
        name = m.group(1) if m else self.connection.getsockname()[0]
        port = TLS["port"]
        url = f"https://{name}{'' if port == 443 else ':' + str(port)}{self.path if self.path.startswith('/') else '/'}"
        self.send_response(307)
        self.send_header("Location", url)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()
        return True

    def do_HEAD(self):
        if self._redirect_https():
            return
        return super().do_HEAD()

    # -- helpers
    def _json(self, obj, code=200, cookie=None):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        for ck in [cookie] if isinstance(cookie, str) else cookie or []:
            self.send_header("Set-Cookie", ck)
        self.end_headers()
        self.wfile.write(body)

    def _body(self, limit=MAX_BODY):
        size = (self.headers.get("Content-Length") or "0").strip()
        if not re.fullmatch(r"[0-9]{1,9}", size):     # also stops a negative size, which would read without end
            raise ValueError("Invalid request")
        n = int(size)
        if n > limit:
            raise ValueError("Request too large")
        raw = self.rfile.read(n) if n else b"{}"
        body = json.loads(raw.decode("utf-8"))
        if not isinstance(body, dict):
            raise ValueError("Invalid data")
        return body

    def _session_cookie(self, cfg, keep=True):
        secs = SESSION_DAYS * 86400 if keep else SESSION_SHORT
        return (f"{COOKIE}={make_session(cfg, secs)}; Path=/; HttpOnly; SameSite=Strict"
                f"{f'; Max-Age={secs}' if keep else ''}{self._cookie_flags()}")

    def _device_cookie(self, on=True):
        val = tf_device_new() if on else ""
        return f"{DEVICE}={val}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_DAYS * 86400 if val else 0}{self._cookie_flags()}"

    def _device_ok(self, cfg):
        jar = http.cookies.SimpleCookie(self.headers.get("Cookie", ""))
        return DEVICE in jar and tf_device_ok(cfg, jar[DEVICE].value)

    def _prove(self, body, ip):
        """For the most sensitive things: being logged in is not enough. Password, and a code when 2FA is on."""
        cfg = load_config()
        if not login_attempt(ip):
            self._json({"error": "Too many attempts. Wait a minute."}, 429)
            return False
        if not check_password(str(body.get("password") or ""), cfg.get("password_hash")):
            time.sleep(0.8)
            self._json({"error": "Wrong dashboard password"}, 403)
            return False
        if tf_on(cfg):
            how = tf_try(body.get("code"), ip)
            if not how or how == "blocked":
                self._json({"error": "Too many wrong codes. Wait 15 minutes" if how else "Wrong code. Each code works only once, so wait for the next one"}, 429 if how else 403)
                return False
        login_ok(ip)
        return True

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
        if self._redirect_https():
            return
        path, q = self._path()
        if path == "/tls-ping":                       # the page uses this to test if a device trusts the certificate
            self.send_response(204); self.send_header("Cache-Control", "no-store"); self.end_headers(); return
        if path == "/homelab-ca.crt":
            try:
                with open(_tls_file("ca.crt"), "rb") as fh:
                    body = fh.read()
            except OSError:
                return self.send_error(404, "HTTPS has not been set up")
            self.send_response(200)
            self.send_header("Content-Type", "application/x-x509-ca-cert")
            self.send_header("Content-Disposition", 'attachment; filename="Homelab-Dashboard-CA.crt"')
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        try:
            if path.startswith("/api/"):
                cfg = load_config()
                locked = bool(cfg.get("private")) and not self._authed()
                if path == "/api/me":
                    return self._json({"auth": self._authed(), "hasPassword": bool(cfg.get("password_hash")),
                                       "pve": pve_ready(cfg) if not locked else False, "private": bool(cfg.get("private")),
                                       "httpPort": int(cfg.get("port") or 80),
                                       "title": "" if not locked else (load_services().get("title") or "Homelab")})
                if path == "/api/version" and locked:
                    return self._json({"current": version()})   # the self-updater's health check needs this
                if locked:
                    return self._json({"error": "You need to log in to view this dashboard", "private": True}, 401)
            if path == "/api/tls":
                if not self._authed():
                    return self._json({"error": "You need to log in"}, 401)
                return self._json({"state": tls_state(), "running": bool(TLS["server"]), "port": TLS["port"] or tls_port(),
                                   "httpPort": int(load_config().get("port") or 80),
                                   "error": TLS["error"], "secure": self._is_tls(), **tls_info()})
            if path == "/api/status":
                return self._json({**status(), "hist": hist_top(), "pausedUntil": notify_paused_until()} if self._authed() else status())
            if path == "/api/services":
                data = _public_services(load_services(), self._authed())
                return self._json(_pihole_flags(data) if self._authed() else data)
            if path == "/api/proxmox":
                px = proxmox()
                return self._json(px if self._authed() else hide_viewers(px))
            if path == "/api/version":
                return self._json(version_info(force=q.get("check") == "1", authed=self._authed()))
            if path == "/api/changes":
                v = lambda x: x if re.fullmatch(r"v?\d{1,4}\.\d{1,4}\.\d{1,4}", x or "") else ""
                return self._json(release_notes(v(q.get("from", "")), v(q.get("to", "")) or version()))
            if path == "/api/update":
                if not self._authed():
                    return self._json({"error": "You need to log in"}, 401)
                return self._json(job_view(int(q.get("since", 0) or 0)))
            if path == "/api/history":
                if not self._authed():
                    return self._json({"error": "You need to log in"}, 401)
                return self._json({"events": hist_view(), "days": HIST_DAYS})
            if path == "/api/backup":
                if not self._authed():
                    return self._json({"error": "You need to log in"}, 401)
                return self._json({"last": cfg.get("backup_at"), "undo": bkf_undo_at(), "twofa": tf_on(cfg)})
            if path == "/api/2fa":
                if not self._authed():
                    return self._json({"error": "You need to log in"}, 401)
                return self._json(tf_view(cfg))
            if path == "/api/notify":
                if not self._authed():
                    return self._json({"error": "You need to log in"}, 401)
                return self._json(notify_view())
            if path == "/api/wol":
                if not self._authed():
                    return self._json({"error": "You need to log in"}, 401)
                host = q.get("host", "")
                if not re.fullmatch(r"[A-Za-z0-9.\-]{1,253}", host):
                    return self._json({"error": "Bad host"}, 400)
                return self._json(mac_detect(host, q.get("port") if (q.get("port") or "").isdigit() else None))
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
        if self._redirect_https():
            return
        path, _ = self._path()
        if path != "/api/services":
            return self.send_error(404)
        if not self._guard():
            return
        try:
            old = {f'{it.get("host")}:{it.get("port") or 161}': it.get("community")
                   for g in load_services().get("groups", []) for it in g.get("items", []) if it.get("type") in ("ups", "synology")}
            body = self._body()
            new_pw, new_pbs = {}, {}
            for g in (body.get("groups") or []) if isinstance(body, dict) else []:
                for it in (g.get("items") or []) if isinstance(g, dict) else []:
                    if isinstance(it, dict) and (is_pihole(it) or "appPw" in it):
                        pw = it.pop("appPw", None)
                        if isinstance(pw, str) and pw:
                            if len(pw) > 200 or not re.fullmatch(r"[\x21-\x7e]+", pw):
                                raise ValueError("The Pi-hole app password looks wrong (no spaces, max 200 characters)")
                            new_pw[f'{it.get("host")}:{it.get("port") or 80}'] = pw
                    if isinstance(it, dict) and it.get("type") == "pbs":
                        sec, tok, fp = (str(it.pop(k, None) or "").strip() for k in ("pbsSecret", "pbsToken", "pbsFp"))
                        if fp and not FP_RE.fullmatch(fp):
                            raise ValueError("The certificate fingerprint looks wrong. Press Test connection again")
                        if sec:
                            if not PBS_SECRET_RE.fullmatch(sec) or not PBS_TOKEN_RE.fullmatch(tok):
                                raise ValueError("The token name or the secret looks wrong")
                            if not fp:
                                raise ValueError("Press Test connection first")
                            new_pbs[pbs_key(it)] = {"token": tok, "secret": sec, "fp": fp}
                        elif fp:
                            new_pbs[pbs_key(it)] = {"fp": fp}                # same token, new certificate approved by the owner
            data = validate_services(body, old)
            save_services(data)
            keep_pbs = set(_pbs_targets())
            keep = {pihole_key(it) for g in data["groups"] for it in g["items"] if is_pihole(it)}
            with _file_lock:
                cfg = load_config()
                pws = {k: v for k, v in (cfg.get("pihole_pw") or {}).items() if k in keep}
                pws.update({k: v for k, v in new_pw.items() if k in keep})
                if pws != (cfg.get("pihole_pw") or {}):
                    cfg["pihole_pw"] = pws
                    write_json(CONFIG, cfg, 0o600)
                was = pbs_secrets(cfg)
                pbs = {k: {**was.get(k, {}), **new_pbs.get(k, {})} for k in keep_pbs if k in was or "secret" in new_pbs.get(k, {})}
                if pbs != was:
                    cfg["pbs"] = pbs
                    write_json(CONFIG, cfg, 0o600)
            for k in new_pbs:
                _pbs["st"].pop(k, None)
            _pbs_wake.set()
            for k in new_pw:
                _pih["sid"].pop(k, None); _pih["at"].pop(k, None)
            def _refresh():
                ph = pihole_poll(force=True)
                with _ups_lock:
                    _ups["data"].update(ph)
                with _status_lock:
                    _status_cache["data"] = None
            threading.Thread(target=_refresh, daemon=True).start()
            threading.Thread(target=ups_poll_once, daemon=True).start()
            with _status_lock:
                _status_cache["data"] = None
            return self._json({"ok": True, "services": _pihole_flags(_public_services(data, True))})
        except ValueError as exc:
            return self._json({"error": str(exc)}, 400)
        except (AttributeError, TypeError):
            return self._json({"error": "Invalid data"}, 400)
        except OSError as exc:
            return self._json({"error": f"Could not save: {exc.strerror or exc}"}, 500)

    def do_POST(self):
        if self._redirect_https():
            return
        path, _ = self._path()
        ip = self.client_address[0]
        try:
            if path == "/api/login":
                if self.headers.get("X-Requested-With") != "dashboard":
                    return self._json({"error": "Rejected"}, 403)
                body = self._body(4096)
                pw = str(body.get("password", ""))
                if not login_attempt(ip):
                    return self._json({"error": "Too many attempts. Wait a minute."}, 429)
                cfg = load_config()
                if cfg.get("password_hash") and check_password(pw, cfg["password_hash"]):
                    keep, extra = True, []
                    if tf_on(cfg) and not (self._device_ok(cfg) and not body.get("code")):
                        if not body.get("code"):                   # the attempt stays counted: no reset before the code is right too
                            return self._json({"ok": False, "need2fa": True})
                        how = tf_try(body.get("code"), ip)
                        if how == "blocked":
                            return self._json({"error": "Too many wrong codes. Wait 15 minutes, or turn two-factor login off with setup.sh"}, 429)
                        if not how:
                            time.sleep(0.8)
                            return self._json({"error": "Wrong code. Each code works only once, so wait for the next one"}, 401)
                        keep = bool(body.get("keep"))
                        extra = [self._device_cookie(keep)]
                    login_ok(ip)
                    return self._json({"ok": True}, cookie=[self._session_cookie(cfg, keep), *extra])
                time.sleep(0.8)
                return self._json({"error": "Wrong password"}, 401)
            if path == "/api/logout":
                return self._json({"ok": True}, cookie=f"{COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{self._cookie_flags()}")
            if not self._guard():
                return
            body = self._body(BKF_MAX * 2 if path == "/api/backup" else MAX_BODY)
            if path == "/api/backup":
                act = body.get("action")
                bpw = str(body.get("backupPassword") or "")
                if act in ("look", "restore"):
                    try:
                        data = bkf_unlock(base64.b64decode(str(body.get("data") or ""), validate=True), bpw)
                    except (binascii.Error, zlib.error, UnicodeDecodeError):
                        raise ValueError("That is not a backup from this dashboard") from None
                    if act == "look":
                        return self._json({"ok": True, **bkf_info(data)})
                    bkf_check(data)
                if act == "make" and len(bpw) < 10:
                    return self._json({"error": "The backup password must be at least 10 characters"}, 400)
                if act not in ("make", "restore", "undo"):
                    return self._json({"error": "Unknown action"}, 400)
                if not self._prove(body, ip):
                    return
                if act == "make":
                    blob = bkf_lock(bkf_collect(), bpw)
                    bkf_check(bkf_unlock(blob, bpw))             # never hand out a file that can't be restored
                    with _file_lock:
                        cfg = load_config(); cfg["backup_at"] = int(time.time()); write_json(CONFIG, cfg, 0o600)
                    hist_add("other", "💾 Backup of the dashboard saved")
                    return self._json({"ok": True, "name": time.strftime("homelab-dashboard-%Y-%m-%d.backup"), "data": base64.b64encode(blob).decode()})
                if act == "undo":
                    data = read_json(BKF_UNDO, None)
                    if not data:
                        return self._json({"error": "There is no restore to undo"}, 400)
                bkf_restore(data, keep_undo=act == "restore")
                if act == "undo":
                    os.remove(BKF_UNDO)
                restart_self()
                return self._json({"ok": True}, cookie=self._session_cookie(load_config()))
            if path == "/api/tls":
                action = body.get("action")
                with _file_lock:
                    cfg = load_config()
                if action == "prepare":
                    try:
                        tls_start()
                    except (RuntimeError, OSError, ssl.SSLError, subprocess.SubprocessError) as exc:
                        TLS["error"] = str(exc)
                        return self._json({"error": str(exc)}, 400)
                    if tls_state(cfg) == "off":
                        cfg["https"] = "ready"
                elif action == "on":
                    if not TLS["server"]:
                        return self._json({"error": "HTTPS is not running yet - create the certificate first"}, 400)
                    cfg["https"] = "on"
                elif action == "off":
                    cfg["https"] = "ready" if TLS["server"] else "off"
                else:
                    return self._json({"error": "Unknown action"}, 400)
                with _file_lock:
                    fresh = load_config(); fresh["https"] = cfg["https"]; write_json(CONFIG, fresh, 0o600)
                return self._json({"ok": True, "state": cfg["https"]})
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
            if path in ("/api/plex/check", "/api/plex/update", "/api/plex/source"):
                gid = str(body.get("id", ""))
                if not re.fullmatch(r"\d{1,9}", gid):
                    return self._json({"error": "Invalid machine"}, 400)
                if path == "/api/plex/update":
                    start_plex_update(gid)
                    return self._json({"ok": True})
                if path == "/api/plex/source":
                    return self._json({"ok": True, "plex": plex_fix_source(gid)})
                return self._json({"ok": True, "plex": plex_check(gid, full=bool(body.get("full")))})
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
                if body.get("type") == "pihole":
                    key = f"{host}:{port}"
                    pw = str(body.get("appPw") or "") or pihole_pw(key)
                    try:
                        _pih["sid"].pop(key + "#test", None)
                        return self._json({"ok": True, "ups": pihole_read(host, port, pw, key + "#test")})
                    except (OSError, ValueError) as exc:
                        return self._json({"error": f"{host}: {getattr(exc, 'reason', '') or exc}"}, 502)
                    finally:
                        _pih["sid"].pop(key + "#test", None)
                comm = str(body.get("community") or "")
                if not comm:
                    comm = next((it.get("community") for g in load_services().get("groups", []) for it in g.get("items", [])
                                 if it.get("type") in ("ups", "synology") and it.get("host") == host), None) or "public"
                if len(comm) > 64:
                    return self._json({"error": "The community is too long"}, 400)
                try:
                    read = nas_read if body.get("type") == "synology" else ups_read
                    return self._json({"ok": True, "ups": read(host, port, comm, "1" if str(body.get("snmpVer")) == "1" else "2c")})
                except (OSError, ValueError, IndexError) as exc:
                    return self._json({"error": f"No answer from {host}: {exc}"}, 502)
                except LookupError as exc:
                    return self._json({"error": f"{host} answered with an SNMP error ({exc})"}, 502)
            if path == "/api/2fa":
                act = body.get("action")
                if act in ("begin", "disable", "codes"):           # being logged in is not enough: prove it is you
                    if not login_attempt(ip):
                        return self._json({"error": "Too many attempts. Wait a minute."}, 429)
                    if not check_password(str(body.get("password") or ""), load_config().get("password_hash")):
                        time.sleep(0.8)
                        return self._json({"error": "Wrong password"}, 403)
                    if act != "begin":
                        how = tf_try(body.get("code"), ip)
                        if how == "blocked":
                            return self._json({"error": "Too many wrong codes. Wait 15 minutes"}, 429)
                        if not how:
                            return self._json({"error": "Wrong code. Each code works only once, so wait for the next one"}, 403)
                    login_ok(ip)
                if act == "begin":
                    return self._json({"ok": True, **tf_begin()})
                if act == "enable":
                    codes = tf_enable(body.get("code"))
                    return self._json({"ok": True, "codes": codes}, cookie=[self._session_cookie(load_config()), self._device_cookie()])
                if act == "disable":
                    tf_off()
                    return self._json({"ok": True}, cookie=self._session_cookie(load_config()))
                if act == "codes":
                    codes, stored = tf_new_codes()
                    with _file_lock:
                        cfg = load_config()
                        if not tf_on(cfg):
                            raise ValueError("Two-factor login is off")
                        cfg["totp"].update(stored)
                        write_json(CONFIG, cfg, 0o600)
                    return self._json({"ok": True, "codes": codes})
                if act == "logoutall":
                    with _file_lock:
                        cfg = load_config()
                        was = self._device_ok(cfg)
                        cfg["session_secret"] = secrets.token_hex(32)
                        (cfg.get("totp") or {}).pop("dev", None)           # remembered devices are forgotten too
                        write_json(CONFIG, cfg, 0o600)
                    return self._json({"ok": True}, cookie=[self._session_cookie(cfg), self._device_cookie(was)])
                return self._json({"error": "Unknown action"}, 400)
            if path == "/api/pbs/test":
                host, tok = str(body.get("host") or "").strip(), str(body.get("token") or "").strip()
                sec, fp = str(body.get("secret") or "").strip(), str(body.get("fp") or "").strip()
                port = body.get("port") or 8007
                if not HOST_RE.match(host):
                    return self._json({"error": "Enter the IP address of the backup server"}, 400)
                if not isinstance(port, int) or not 1 <= port <= 65535:
                    return self._json({"error": "The port must be between 1 and 65535"}, 400)
                if not PBS_TOKEN_RE.fullmatch(tok):
                    return self._json({"error": "The token name must look like root@pam!dashboard"}, 400)
                saved = pbs_secrets().get(f"{host}:{port}") or {}
                if not sec:                                    # the saved secret only ever goes to the address and token it belongs to
                    if not saved.get("secret") or saved.get("token") != tok:
                        return self._json({"error": "Paste the secret too"}, 400)
                    sec, fp = saved["secret"], fp or saved.get("fp") or ""
                elif not PBS_SECRET_RE.fullmatch(sec):
                    return self._json({"error": "That is not the whole secret. It has 36 characters, like 1a2b3c4d-…"}, 400)
                if fp and not FP_RE.fullmatch(fp):
                    return self._json({"error": "The certificate fingerprint looks wrong"}, 400)
                try:
                    return self._json({"ok": True, **pbs_test(host, port, tok, sec, fp or None)})
                except PbsError as exc:
                    if exc.why == "cert":
                        return self._json({"error": "The certificate has changed since the card was set up", "cert": exc.fp}, 409)
                    return self._json({"error": str(exc)}, 502)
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
                if not update_repo(cfg):
                    return self._json({"error": "No GitHub repository is configured"}, 400)
                with open(UPDATE_REQ, "w") as fh:
                    fh.write("manual\n")
                return self._json({"ok": True})
            if path == "/api/notify":
                return self._json({"ok": True, "notify": notify_save(body)})
            if path == "/api/wol":
                try:
                    mac = wol_send(str(body.get("host") or ""))
                except ValueError as exc:
                    return self._json({"error": str(exc)}, 400)
                except OSError as exc:
                    return self._json({"error": str(exc)}, 502)
                return self._json({"ok": True, "mac": mac})
            if path == "/api/notify/test":
                try:
                    notify_test()
                except OSError as exc:
                    return self._json({"error": f"Could not reach {ntfy_cfg()['server']}: {exc}"}, 502)
                return self._json({"ok": True})
            if path == "/api/settings":
                with _file_lock:
                    cfg = load_config()
                    if "autoUpdate" in body:
                        cfg["auto_update"] = bool(body["autoUpdate"])
                    if "private" in body:
                        if body["private"] and not cfg.get("password_hash"):
                            return self._json({"error": "Set a password first (run setup.sh)"}, 400)
                        cfg["private"] = bool(body["private"])
                    write_json(CONFIG, cfg, 0o600)
                return self._json({"ok": True})
        except ValueError as exc:
            return self._json({"error": str(exc)}, 400)
        except Exception as exc:  # noqa: BLE001
            return self._json({"error": str(exc)}, 500)
        self.send_error(404)


# ---------------------------------------------------------------- command line

class TLSHandler(Handler):
    """Same pages as Handler, over https. The TLS handshake runs here (in the request's own thread),
    so a slow or untrusting client can never hold up the others."""
    timeout = 60

    def setup(self):
        self.request.settimeout(60)            # browsers open spare connections early and use them later
        self.request.do_handshake()
        super().setup()


def cli_set_password():
    pw = sys.stdin.readline().rstrip("\n")
    if len(pw) < 8:
        sys.exit("The password must be at least 8 characters")
    with _file_lock:
        cfg = load_config()
        cfg["password_hash"] = hash_password(pw)
        cfg["session_secret"] = secrets.token_hex(32)  # logs everyone out
        (cfg.get("totp") or {}).pop("dev", None)       # and forgets remembered devices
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
    ap.add_argument("--https-off", action="store_true", help="turn HTTPS off (if you are locked out)")
    ap.add_argument("--2fa-off", dest="tf_off", action="store_true", help="turn two-factor login off (lost phone and backup codes)")
    ap.add_argument("--test-channel", choices=["on", "off"], help=argparse.SUPPRESS)   # maintainer only
    args = ap.parse_args()

    if args.set_password:
        return cli_set_password()
    if args.init_config:
        return cli_init_config(args)
    if args.pve_connect:
        return cli_pve_connect()
    if args.test_channel:
        with _file_lock:
            cfg = load_config(); cfg["test_channel"] = args.test_channel == "on"; write_json(CONFIG, cfg, 0o600)
        print("Test channel " + args.test_channel + ". Restart the dashboard: systemctl restart homelab-dashboard")
        return
    if args.tf_off:
        print("Two-factor login is off. Log in with your password" if tf_off() else "Two-factor login was not on")
        return
    if args.https_off:
        with _file_lock:
            cfg = load_config(); cfg["https"] = "off"; write_json(CONFIG, cfg, 0o600)
        print("HTTPS is off - plain http:// again after the dashboard restarts")
        return
    if args.validate:
        try:
            validate_services(read_json(args.validate, None))
            print("✓ OK")
        except (ValueError, json.JSONDecodeError) as exc:
            sys.exit(f"✗ {exc}")
        return

    port = args.port or int(load_config().get("port") or os.environ.get("PORT", 8080))
    server = _Server((args.bind, port), Handler)
    BIND["addr"] = args.bind
    _tls_boot()
    threading.Thread(target=_tls_loop, daemon=True).start()
    threading.Thread(target=_recheck_loop, daemon=True).start()
    threading.Thread(target=_check_loop, daemon=True).start()
    threading.Thread(target=_ups_loop, daemon=True).start()
    threading.Thread(target=_pbs_loop, daemon=True).start()
    threading.Thread(target=_notify_loop, daemon=True).start()
    threading.Thread(target=_uptime_loop, daemon=True).start()
    server.daemon_threads = True
    print(f"MorphyDK Homelab v{version()} running on http://{args.bind}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
