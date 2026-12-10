#!/usr/bin/env python3
"""Updates the dashboard from the latest GitHub release.

Run as root by systemd:
  * when you click "Update now" on the page   (homelab-dashboard-update.path)
  * every night around 04:20                  (homelab-dashboard-update.timer), if auto-update is on

Safety net: the new version is checked before it is used, the old one is kept,
and if the new one does not start correctly it is rolled back automatically.
Your services, password and SSH key live in /var/lib and are never touched.
"""
import json
import os
import pwd
import py_compile
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

APP = "/opt/homelab-dashboard"
STATE = "/var/lib/homelab-dashboard"
REQ = os.path.join(STATE, "update-request")
STATUS = os.path.join(STATE, "update-status.json")
CONFIG = os.path.join(STATE, "config.json")
FILES = ["index.html", "server.py", "self_update.py", "VERSION", "guest.sh", "setup.sh"]
UA = {"User-Agent": "homelab-dashboard", "Accept": "application/vnd.github+json"}


def vtuple(v):
    nums = [int(n) for n in re.findall(r"\d+", str(v or ""))[:3]]
    return tuple(nums + [0] * (3 - len(nums)))


def status(state, message, **extra):
    data = {"state": state, "message": message, "at": int(time.time() * 1000), **extra}
    tmp = STATUS + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False)
    try:
        pw = pwd.getpwnam("dashboard")
        os.chown(tmp, pw.pw_uid, pw.pw_gid)
    except KeyError:
        pass
    os.chmod(tmp, 0o644)
    os.replace(tmp, STATUS)
    print(f"[{state}] {message}", flush=True)


def current_version():
    try:
        with open(os.path.join(APP, "VERSION"), encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return "0.0.0"


def healthy(port, want, seconds=20):
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/version", timeout=2) as r:
                if json.load(r).get("current") == want:
                    return True
        except Exception:  # noqa: BLE001
            pass
        time.sleep(1)
    return False


def main():
    manual = os.path.exists(REQ)
    if manual:
        os.remove(REQ)
    try:
        with open(CONFIG, encoding="utf-8") as fh:
            cfg = json.load(fh)
    except (OSError, ValueError):
        cfg = {}
    if not manual and not cfg.get("auto_update", True):
        return 0
    repo = cfg.get("github_repo") or ""
    if not re.fullmatch(r"[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+", repo):
        status("error", "No valid GitHub repository is configured")
        return 1
    port = int(cfg.get("port") or 80)
    cur = current_version()

    status("running", "Asking GitHub for the latest version…")
    try:
        req = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases/latest", headers=UA)
        with urllib.request.urlopen(req, timeout=15) as r:
            tag = json.load(r)["tag_name"]
    except Exception as exc:  # noqa: BLE001
        status("error", f"Could not fetch from GitHub: {exc}")
        return 1
    if vtuple(tag) <= vtuple(cur):
        status("uptodate", f"You already have the latest version ({cur})")
        return 0

    status("running", f"Downloading {tag}…", to=tag, frm=cur)
    work = tempfile.mkdtemp(prefix="hd-update-")
    backup = os.path.join(STATE, "backups", f"app-{cur}")
    try:
        archive = os.path.join(work, "release.tar.gz")
        req = urllib.request.Request(f"https://api.github.com/repos/{repo}/tarball/{tag}", headers=UA)
        with urllib.request.urlopen(req, timeout=60) as r, open(archive, "wb") as fh:
            got = 0
            while chunk := r.read(65536):
                got += len(chunk)
                if got > 20 * 1024 * 1024:
                    raise RuntimeError("The release is suspiciously large - aborting")
                fh.write(chunk)
        with tarfile.open(archive) as tar:
            tar.extractall(work, filter="data")
        tops = [d for d in os.listdir(work) if os.path.isdir(os.path.join(work, d))]
        if len(tops) != 1:
            raise RuntimeError("Unexpected content in the release")
        src = os.path.join(work, tops[0])
        missing = [f for f in FILES if not os.path.isfile(os.path.join(src, f))]
        if missing:
            raise RuntimeError(f"The release is missing: {', '.join(missing)}")

        status("running", "Checking the new version…", to=tag, frm=cur)
        for f in ("server.py", "self_update.py"):
            py_compile.compile(os.path.join(src, f), doraise=True, cfile=os.path.join(work, f + "c"))
        with open(os.path.join(src, "VERSION"), encoding="utf-8") as fh:
            new_ver = fh.read().strip()
        if vtuple(new_ver) != vtuple(tag):
            raise RuntimeError(f"The VERSION file ({new_ver}) does not match the release ({tag})")

        status("running", f"Installing {new_ver}…", to=new_ver, frm=cur)
        shutil.rmtree(backup, ignore_errors=True)
        os.makedirs(backup)
        for f in FILES:
            if os.path.exists(os.path.join(APP, f)):
                shutil.copy2(os.path.join(APP, f), backup)
        for f in FILES:
            shutil.copy2(os.path.join(src, f), os.path.join(APP, f + ".new"))
            os.chmod(os.path.join(APP, f + ".new"), 0o755 if f.endswith((".py", ".sh")) else 0o644)
            os.replace(os.path.join(APP, f + ".new"), os.path.join(APP, f))

        subprocess.run(["systemctl", "restart", "homelab-dashboard"], check=False)
        if healthy(port, new_ver):
            olds = sorted((d for d in os.listdir(os.path.join(STATE, "backups")) if d.startswith("app-")),
                          key=lambda d: os.path.getmtime(os.path.join(STATE, "backups", d)))
            for d in olds[:-3]:
                shutil.rmtree(os.path.join(STATE, "backups", d), ignore_errors=True)
            status("done", f"Updated from {cur} to {new_ver}", to=new_ver, frm=cur)
            return 0

        # Roll back
        for f in FILES:
            if os.path.exists(os.path.join(backup, f)):
                shutil.copy2(os.path.join(backup, f), os.path.join(APP, f))
        subprocess.run(["systemctl", "restart", "homelab-dashboard"], check=False)
        status("error", f"{new_ver} did not start correctly - rolled back to {cur}", frm=cur)
        return 1
    except Exception as exc:  # noqa: BLE001
        status("error", f"Update aborted: {exc}", frm=cur)
        return 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
