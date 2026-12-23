#!/usr/bin/env python3
"""Updates the dashboard from the latest GitHub release.

Run as root by systemd:
  * when you click "Update now" on the page   (homelab-dashboard-update.path)
  * every night around 04:20                  (homelab-dashboard-update.timer), if auto-update is on

Safety net: the new version is checked before it is used, the old one is kept,
and if the new one does not start correctly it is rolled back automatically.
Your services, password and SSH key live in /var/lib and are never touched.

Security: this runs as root, while /var/lib/homelab-dashboard belongs to the
unprivileged "dashboard" user. So nothing in there is trusted:
  * the GitHub repository comes from a root-owned file (TRUST), never from config.json
  * the code backups live in a root-only folder (ROOT_STATE)
  * files in the dashboard's folder are never opened through symlinks
"""
import json
import os
import pwd
import py_compile
import re
import shutil
import stat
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
ROOT_STATE = "/var/lib/homelab-dashboard-update"      # root only (0700)
TRUST = "/etc/homelab-dashboard/update-repo"          # root-owned: which GitHub repo to install code from
DEFAULT_REPO = "MorphyDK/homelab-dashboard"
REPO_RE = r"[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+"
FILES = ["index.html", "server.py", "self_update.py", "VERSION", "guest.sh", "setup.sh"]
UA = {"User-Agent": "homelab-dashboard", "Accept": "application/vnd.github+json"}


def vtuple(v):
    nums = [int(n) for n in re.findall(r"\d+", str(v or ""))[:3]]
    return tuple(nums + [0] * (3 - len(nums)))


def status(state, message, **extra):
    data = {"state": state, "message": message, "at": int(time.time() * 1000), **extra}
    # mkstemp creates a brand-new file with a random name (O_EXCL), so a planted symlink can't redirect the write
    fd, tmp = tempfile.mkstemp(prefix=".update-status-", dir=STATE)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False)
            try:
                pw = pwd.getpwnam("dashboard")
                os.fchown(fh.fileno(), pw.pw_uid, pw.pw_gid)
            except KeyError:
                pass
            os.fchmod(fh.fileno(), 0o644)
        os.replace(tmp, STATUS)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    print(f"[{state}] {message}", flush=True)


def read_config():
    """config.json is written by the dashboard user: read it, but never through a symlink."""
    try:
        fd = os.open(CONFIG, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return {}
    try:
        with os.fdopen(fd, encoding="utf-8") as fh:
            if not os.path.isfile(CONFIG) or os.fstat(fh.fileno()).st_size > 1_000_000:
                return {}
            cfg = json.load(fh)
            return cfg if isinstance(cfg, dict) else {}
    except (OSError, ValueError):
        return {}


def root_owned(path):
    st = os.lstat(path)
    return stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022


def trusted_repo(cfg):
    """Which GitHub repo code may be installed from. Only root can change it (setup.sh writes it).
    Returns "" when updates from GitHub are turned off."""
    try:
        if not root_owned(TRUST):
            return ""          # exists but is a link or not root's own file: trust nothing
        with open(TRUST, encoding="utf-8") as fh:
            val = fh.read().strip()
        return val if re.fullmatch(REPO_RE, val) else ""
    except FileNotFoundError:
        pass
    # First run after upgrading from an older version: remember the repo once, in the root-owned file.
    val = cfg.get("github_repo")
    val = val if isinstance(val, str) and re.fullmatch(REPO_RE, val) else (DEFAULT_REPO if val is None else "")
    os.makedirs(os.path.dirname(TRUST), mode=0o755, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(TRUST))
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write((val or "-") + "\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, TRUST)
    return val


def backup_root():
    """Root-only folder for the code backups. Refuses a symlink or a folder someone else owns."""
    os.makedirs(ROOT_STATE, mode=0o700, exist_ok=True)
    st = os.lstat(ROOT_STATE)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0:
        raise RuntimeError(f"{ROOT_STATE} is not a root-owned folder - aborting")
    os.chmod(ROOT_STATE, 0o700)
    return ROOT_STATE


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


def put_back(backup):
    """Puts the previous version back. Every file is tried, also when one fails."""
    ok = True
    for f in FILES:
        src, dst = os.path.join(backup, f), os.path.join(APP, f)
        if os.path.exists(src):
            try:
                shutil.copy2(src, dst + ".new")
                os.replace(dst + ".new", dst)
            except OSError as exc:
                ok = False
                print(f"could not put {f} back: {exc}", flush=True)
    return ok


def clear_new():
    for f in FILES:
        try:
            os.unlink(os.path.join(APP, f + ".new"))
        except OSError:
            pass


def main():
    manual = os.path.lexists(REQ)
    if manual:
        os.remove(REQ)
    cfg = read_config()
    if not manual and not cfg.get("auto_update", True):
        return 0
    repo = trusted_repo(cfg)
    if not repo:
        status("error", "Updates from GitHub are turned off (run setup.sh to change the repository)")
        return 1
    try:
        port = int(cfg.get("port") or 80)
    except (TypeError, ValueError):
        port = 80
    cur = current_version()

    status("running", "Asking GitHub for the latest version…")
    test = bool(cfg.get("test_channel"))
    try:
        if test:   # maintainer's test channel: pre-releases count too
            req = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases?per_page=30", headers=UA)
            with urllib.request.urlopen(req, timeout=15) as r:
                rels = json.load(r)
            ok = [x for x in (rels if isinstance(rels, list) else [])
                  if isinstance(x, dict) and not x.get("draft") and re.fullmatch(r"v\d+\.\d+\.\d+", str(x.get("tag_name")))]
            if not ok:
                raise RuntimeError("no releases")
            tag = max(ok, key=lambda x: vtuple(x["tag_name"]))["tag_name"]
        else:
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
    switching, backup = False, ""
    try:
        broot = backup_root()
        backup = os.path.join(broot, f"app-{re.sub(r'[^0-9A-Za-z.]', '', cur)}")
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
        # First place every new file next to the old one (this is where a full disk shows up), then switch them all.
        for f in FILES:
            shutil.copy2(os.path.join(src, f), os.path.join(APP, f + ".new"))
            os.chmod(os.path.join(APP, f + ".new"), 0o755 if f.endswith((".py", ".sh")) else 0o644)
        switching = True
        for f in FILES:
            os.replace(os.path.join(APP, f + ".new"), os.path.join(APP, f))

        subprocess.run(["systemctl", "restart", "homelab-dashboard"], check=False)
        if healthy(port, new_ver):
            switching = False                 # it runs: a problem while tidying up below must not undo it
            olds = sorted((d for d in os.listdir(broot) if d.startswith("app-")),
                          key=lambda d: os.path.getmtime(os.path.join(broot, d)))
            for d in olds[:-3]:
                shutil.rmtree(os.path.join(broot, d), ignore_errors=True)
            # Old versions kept their code backups in the dashboard's own folder: remove them safely.
            try:
                dfd = os.open(os.path.join(STATE, "backups"), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            except OSError:
                dfd = None
            if dfd is not None:
                try:
                    for d in os.listdir(dfd):
                        if d.startswith("app-"):
                            shutil.rmtree(d, dir_fd=dfd, ignore_errors=True)
                finally:
                    os.close(dfd)
            status("done", f"Updated from {cur} to {new_ver}", to=new_ver, frm=cur)
            return 0

        # Roll back
        switching = False
        put_back(backup)
        subprocess.run(["systemctl", "restart", "homelab-dashboard"], check=False)
        status("error", f"{new_ver} did not start correctly - rolled back to {cur}", frm=cur)
        return 1
    except Exception as exc:  # noqa: BLE001
        clear_new()
        if switching:                         # stopped half way: never leave a mix of old and new files
            put_back(backup)
            subprocess.run(["systemctl", "restart", "homelab-dashboard"], check=False)
        status("error", f"Update aborted: {exc}", frm=cur)
        return 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
