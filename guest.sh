#!/usr/bin/env bash
# MorphyDK Homelab Dashboard __VERSION__ - prepares this machine for updates from the dashboard.
#
#   Set up:   curl -fsSL http://DASHBOARD/g | sh       (works as root and with sudo)
#             wget -qO- http://DASHBOARD/g | sh        (if curl is missing)
#   Remove:   curl -fsSL http://DASHBOARD/g | sh -s -- --remove
#   (--refresh only rewrites the update script; used by the script's own selfupdate)
#
# What happens:
#   * the script /usr/local/sbin/homelab-dashboard-update is installed. It can ONLY answer "hello",
#     count waiting updates (read-only), run apt update + upgrade (never removes packages,
#     respects apt-mark hold), reboot the machine,
#     and update itself from YOUR GitHub repo (never from the dashboard).
#   * the dashboard's key is added to /root/.ssh/authorized_keys, locked to that script
#     and only from the dashboard's IP. No terminal, no file transfer, no forwarding.
#   * if no SSH server is present, openssh-server is installed.
set -euo pipefail

PUBKEY='__PUBKEY__'
FROM='__FROM__'
REPO='__REPO__'
CONF=/etc/homelab-dashboard-update.conf
MODE="${1:-}"
SCRIPT=/usr/local/sbin/homelab-dashboard-update
AK=/root/.ssh/authorized_keys

G='\033[1;32m'; C='\033[1;36m'; Y='\033[1;33m'; R='\033[1;31m'; B='\033[1m'; N='\033[0m'
ok(){  echo -e " ${G}✓${N} $*"; }
step(){ echo -e " ${C}›${N} $*"; }
die(){ echo -e " ${R}✗ $*${N}" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Must be run as root. Use: curl -fsSL http://$FROM/g | sh"
if [[ "$MODE" != "--refresh" ]]; then
  [[ "$PUBKEY" == ssh-ed25519* ]] || die "The script must be downloaded from the dashboard (http://DASHBOARD/g)"
fi

echo -e "\n ${B}MorphyDK Homelab${N} · $(hostname)\n"

if [[ "$MODE" == "--remove" ]]; then
  [[ -f "$AK" ]] && { grep -v "homelab-dashboard-update" "$AK" > "$AK.tmp" || true; cat "$AK.tmp" > "$AK"; rm -f "$AK.tmp"; }
  rm -f "$SCRIPT" "$CONF"
  ok "The dashboard's access has been removed from this machine"
  exit 0
fi

command -v apt-get >/dev/null || die "Only Debian/Ubuntu (apt) is supported"

step "Update script"
cat > "$SCRIPT" <<'EOS'
#!/bin/sh
# Called ONLY by the dashboard's locked SSH key. Knows six commands: hello, check, run, autoremove, reboot and selfupdate.
case "${SSH_ORIGINAL_COMMAND:-}" in
  hello)
    echo "homelab-dashboard-update 5 $(hostname)" ;;
  check)
    # Read-only: refreshes the package lists and COUNTS waiting updates. Installs nothing.
    exec 9>/run/homelab-dashboard-update.lock
    flock -n 9 || { echo "@@BUSY"; exit 75; }
    export DEBIAN_FRONTEND=noninteractive LC_ALL=C
    apt-get update -qq -o DPkg::Lock::Timeout=60 >/dev/null 2>&1 || true
    apt-get -s upgrade --with-new-pkgs 2>/dev/null | awk '/^Inst /{n++; if (tolower($0) ~ /security/) s++} END {printf "@@PENDING %d %d\n", n+0, s+0}'
    # Also only a simulation: which packages "apt autoremove" WOULD remove (old kernels, unused libraries)
    apt-get -s autoremove 2>/dev/null | awk '/^Remv /{n++; if (n <= 40) l = l " " $2} END {printf "@@AUTOREMOVE %d%s\n", n+0, l}'
    [ -f /var/run/reboot-required ] && echo "@@REBOOT"
    exit 0 ;;
  run)
    exec 9>/run/homelab-dashboard-update.lock
    flock -n 9 || { echo "@@BUSY"; exit 75; }
    export DEBIAN_FRONTEND=noninteractive LC_ALL=C
    apt-get update -q -o DPkg::Lock::Timeout=180 && \
    apt-get -y -q -o DPkg::Lock::Timeout=180 \
      -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade --with-new-pkgs
    rc=$?
    [ -f /var/run/reboot-required ] && echo "@@REBOOT"
    exit $rc ;;
  autoremove)
    # Only when you press Remove in the dashboard. No --purge, so configuration files are kept.
    exec 9>/run/homelab-dashboard-update.lock
    flock -n 9 || { echo "@@BUSY"; exit 75; }
    export DEBIAN_FRONTEND=noninteractive LC_ALL=C
    apt-get -y -q -o DPkg::Lock::Timeout=180 autoremove
    exit $? ;;
  reboot)
    echo "@@REBOOTING"
    nohup setsid sh -c 'sleep 2; systemctl reboot || reboot' >/dev/null 2>&1 </dev/null &
    exit 0 ;;
  "selfupdate "*)
    # Fetches the new script from YOUR GitHub repo at an exact release tag - never from the dashboard.
    tag="${SSH_ORIGINAL_COMMAND#selfupdate }"
    echo "$tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' || { echo "Invalid version" >&2; exit 2; }
    REPO=""; [ -f /etc/homelab-dashboard-update.conf ] && . /etc/homelab-dashboard-update.conf
    echo "$REPO" | grep -Eq '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$' || { echo "No GitHub repository configured" >&2; exit 3; }
    url="https://raw.githubusercontent.com/$REPO/$tag/guest.sh"
    tmp="$(mktemp)"
    if command -v curl >/dev/null 2>&1; then curl -fsSL "$url" -o "$tmp"; else wget -qO "$tmp" "$url"; fi || { rm -f "$tmp"; echo "Download failed: $url" >&2; exit 4; }
    head -n 1 "$tmp" | grep -q bash && grep -q "homelab-dashboard-update" "$tmp" || { rm -f "$tmp"; echo "Unexpected file" >&2; exit 5; }
    bash "$tmp" --refresh; rc=$?; rm -f "$tmp"; exit $rc ;;
  *)
    echo "Rejected" >&2; exit 2 ;;
esac
EOS
chmod 755 "$SCRIPT"
ok "$SCRIPT"
if [[ "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
  echo "REPO=$REPO" > "$CONF"; chmod 644 "$CONF"
  ok "future script updates come from github.com/$REPO"
fi
if [[ "$MODE" == "--refresh" ]]; then
  echo "@@SCRIPT_UPDATED"
  exit 0
fi

step "SSH server"
if ! command -v sshd >/dev/null 2>&1 && [[ ! -x /usr/sbin/sshd ]]; then
  echo "   installing openssh-server…"
  DEBIAN_FRONTEND=noninteractive apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server >/dev/null
fi
systemctl enable --now ssh >/dev/null 2>&1 || systemctl enable --now sshd >/dev/null 2>&1 || true
prl="$(/usr/sbin/sshd -T 2>/dev/null | awk '/^permitrootlogin/{print $2}')"
if [[ "$prl" == "no" ]]; then
  echo -e " ${Y}!${N} SSH does not allow root login. The dashboard needs key-based login as root."
  echo -e "   Set ${C}PermitRootLogin prohibit-password${N} in /etc/ssh/sshd_config and run: systemctl restart ssh"
  die "Aborted - nothing was changed in authorized_keys"
fi
ok "running (root login with key only: ${prl:-default})"

step "Dashboard key"
install -d -m 700 /root/.ssh
touch "$AK"; chmod 600 "$AK"
grep -v "homelab-dashboard-update" "$AK" > "$AK.tmp" || true
echo "command=\"$SCRIPT\",from=\"$FROM\",restrict $PUBKEY" >> "$AK.tmp"
cat "$AK.tmp" > "$AK"; rm -f "$AK.tmp"
ok "locked to the update script and only from $FROM"

ip4="$(hostname -I 2>/dev/null | awk '{print $1}')"
echo -e "\n ${G}${B}Ready!${N} Go back to the dashboard and press ${B}Test and save${N}. This machine's IP: ${C}${ip4:-unknown}${N}\n"
