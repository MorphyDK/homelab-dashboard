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
#     respects apt-mark hold), reboot the machine, look after Plex Media Server if it is installed
#     here (show who is watching, update it when nobody is, repair its apt source),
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
# Called ONLY by the dashboard's locked SSH key. Knows ten commands: hello, check, count, run, autoremove, reboot,
# plex, plexupdate, plexrepo and selfupdate.

# ---- Plex helpers (do nothing on machines without Plex Media Server)
PLEX_URL=127.0.0.1:32400
PLEX_KEYRING=/etc/apt/keyrings/plexmediaserver.v2.gpg
PLEX_LIST=/etc/apt/sources.list.d/plex.list

plex_version() { dpkg-query -W -f='${db:Status-Abbrev} ${Version}\n' plexmediaserver 2>/dev/null | sed -n 's/^[a-z][iUFWt][^ ]* *//p'; }
plex_held() { dpkg-query -W -f='${db:Status-Abbrev}' plexmediaserver 2>/dev/null | grep -q '^h'; }
plex_pid() {
  pid="$(systemctl show plexmediaserver -p MainPID --value 2>/dev/null)"
  [ "${pid:-0}" != 0 ] || pid="$(pidof 'Plex Media Server' 2>/dev/null | awk '{print $1}')"
  echo "${pid:-}"
}
plex_get() {
  # Asks Plex on this machine only. The token goes in through a pipe/private file, so it never shows up in "ps".
  for scheme in http https; do
    if command -v curl >/dev/null 2>&1; then
      printf 'header = "X-Plex-Token: %s"\n' "$PX_TOKEN" | curl -fsk -m 8 --noproxy '*' -K - "$scheme://$PLEX_URL$1" 2>/dev/null && return 0
    else
      cf="$(mktemp)"; printf 'header = X-Plex-Token: %s\n' "$PX_TOKEN" > "$cf"
      wget --config="$cf" --no-proxy --no-check-certificate -q -T 8 -t 1 -O - "$scheme://$PLEX_URL$1" 2>/dev/null; wrc=$?
      rm -f "$cf"; [ $wrc -eq 0 ] && return 0
    fi
  done
  return 1
}
plex_sessions() {
  # PX_N = number of streams right now, or "?" when Plex runs but does not answer. "?" counts as in use.
  PX_N="?"; PX_XML=""; PX_TOKEN=""
  ppid="$(plex_pid)"
  [ -n "$ppid" ] || { PX_N=0; return 0; }
  dir="$(tr '\0' '\n' 2>/dev/null < "/proc/$ppid/environ" | sed -n 's/^PLEX_MEDIA_SERVER_APPLICATION_SUPPORT_DIR=//p' | head -n 1)"
  prefs="${dir:-/var/lib/plexmediaserver/Library/Application Support}/Plex Media Server/Preferences.xml"
  # Plex's own token is read here, used here, and never sent to the dashboard
  PX_TOKEN="$(sed -n 's/.* PlexOnlineToken="\([A-Za-z0-9_.-]*\)".*/\1/p' "$prefs" 2>/dev/null | head -n 1)"
  PX_XML="$(plex_get /status/sessions | tr '\r\n' '  ')"
  n="$(printf '%s' "$PX_XML" | sed -n 's/.*<MediaContainer[^>]* size="\([0-9][0-9]*\)".*/\1/p')"
  [ -z "$n" ] || PX_N="$n"
}
plex_files() { for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do [ -f "$f" ] && echo "$f"; done; }
plex_source() {
  # old = Plex's retired repository, ok = the current one, broken = configured but apt cannot read it
  if plex_files | while read -r f; do grep -Eq '^[^#]*downloads\.plex\.tv/repo' "$f" && echo y; done | grep -q y; then echo old
  elif apt-cache policy plexmediaserver 2>/dev/null | grep -q 'https://repo\.plex\.tv/deb'; then echo ok
  elif plex_files | while read -r f; do grep -Eq '^[^#]*repo\.plex\.tv/deb' "$f" && echo y; done | grep -q y; then echo broken
  else echo missing; fi
}
plex_free() { plex_sessions; [ "$PX_N" = 0 ] && return 0; echo "@@PLEXBUSY $PX_N"; return 1; }

reboot_needed() {
  # Ubuntu leaves this file after an update that needs a reboot
  [ -f /var/run/reboot-required ] && return 0
  # Debian does not, so compare the running kernel with the newest one installed. Containers use the host's kernel.
  if command -v systemd-detect-virt >/dev/null 2>&1 && systemd-detect-virt -c -q 2>/dev/null; then return 1; fi
  grep -qa 'container=' /proc/1/environ 2>/dev/null && return 1
  run="$(uname -r)"
  newest="$(ls /boot/vmlinuz-* 2>/dev/null | sed 's|.*/vmlinuz-||' | sort -V | tail -n 1)"
  [ -n "$newest" ] && [ "$newest" != "$run" ]
}

case "${SSH_ORIGINAL_COMMAND:-}" in
  hello)
    echo "homelab-dashboard-update 10 $(hostname)" ;;
  check)
    # Read-only: refreshes the package lists and COUNTS waiting updates. Installs nothing.
    exec 9>/run/homelab-dashboard-update.lock
    flock -n 9 || { echo "@@BUSY"; exit 75; }
    export DEBIAN_FRONTEND=noninteractive LC_ALL=C
    apt-get update -qq -o DPkg::Lock::Timeout=60 >/dev/null 2>&1 || true
    apt-get -s upgrade --with-new-pkgs 2>/dev/null | awk '/^Inst /{n++; if (tolower($0) ~ /security/) s++} END {printf "@@PENDING %d %d\n", n+0, s+0}'
    # Also only a simulation: which packages "apt autoremove" WOULD remove (old kernels, unused libraries)
    apt-get -s autoremove 2>/dev/null | awk '/^Remv /{n++; if (n <= 40) l = l " " $2} END {printf "@@AUTOREMOVE %d%s\n", n+0, l}'
    reboot_needed && echo "@@REBOOT"
    echo "@@UPTIME $(cut -d. -f1 /proc/uptime 2>/dev/null)"
    exit 0 ;;
  count)
    # Read-only and quick: counts waiting updates from the package lists already on the machine (no download).
    # Lets the dashboard notice within minutes that the machine was updated by hand.
    exec 9>/run/homelab-dashboard-update.lock
    flock -n 9 || { echo "@@BUSY"; exit 75; }
    export LC_ALL=C
    apt-get -s upgrade --with-new-pkgs 2>/dev/null | awk '/^Inst /{n++; if (tolower($0) ~ /security/) s++} END {printf "@@PENDING %d %d\n", n+0, s+0}'
    apt-get -s autoremove 2>/dev/null | awk '/^Remv /{n++; if (n <= 40) l = l " " $2} END {printf "@@AUTOREMOVE %d%s\n", n+0, l}'
    reboot_needed && echo "@@REBOOT"
    echo "@@UPTIME $(cut -d. -f1 /proc/uptime 2>/dev/null)"
    exit 0 ;;
  run)
    exec 9>/run/homelab-dashboard-update.lock
    flock -n 9 || { echo "@@BUSY"; exit 75; }
    export DEBIAN_FRONTEND=noninteractive LC_ALL=C
    set -- -y -q -o DPkg::Lock::Timeout=180 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold
    apt-get update -q -o DPkg::Lock::Timeout=180; rc=$?
    pin=""; pv="$(plex_version)"
    if [ $rc -eq 0 ] && [ -n "$pv" ]; then
      # Plex lives here: download first, then look who is watching at the very last moment.
      # If anyone is, everything else is updated and Plex stays on its version until next time.
      apt-get "$@" --download-only upgrade --with-new-pkgs; rc=$?
      plex_sessions
      if [ "$PX_N" != 0 ]; then
        pin="$(mktemp)"
        { printf 'Package: plexmediaserver\nPin: version %s\nPin-Priority: 1001\n\n' "$pv"; cat /etc/apt/preferences 2>/dev/null; } > "$pin"
        chmod 644 "$pin"
        set -- "$@" -o "Dir::Etc::Preferences=$pin"
        # While people watch, no service may be restarted by the update (needrestart): Plex keeps running untouched
        export NEEDRESTART_SUSPEND=1 NEEDRESTART_MODE=l
        if apt-get "$@" -s upgrade --with-new-pkgs 2>/dev/null | grep -q '^Inst plexmediaserver '; then
          echo "Could not keep Plex out of the update while it is in use - nothing was installed"; rm -f "$pin"; exit 1
        fi
        echo "@@PLEXHELD $PX_N"
      fi
    fi
    [ $rc -ne 0 ] || { apt-get "$@" upgrade --with-new-pkgs; rc=$?; }
    [ -z "$pin" ] || rm -f "$pin"
    reboot_needed && echo "@@REBOOT"
    exit $rc ;;
  autoremove)
    # Only when you press Remove in the dashboard. No --purge, so configuration files are kept.
    exec 9>/run/homelab-dashboard-update.lock
    flock -n 9 || { echo "@@BUSY"; exit 75; }
    export DEBIAN_FRONTEND=noninteractive LC_ALL=C
    apt-get -y -q -o DPkg::Lock::Timeout=180 autoremove
    exit $? ;;
  plex)
    # Read-only: Plex version, waiting version, apt source and what is playing right now.
    export LC_ALL=C
    pv="$(plex_version)"
    [ -n "$pv" ] || { echo "@@PLEX none"; exit 0; }
    cand="$(apt-cache policy plexmediaserver 2>/dev/null | sed -n 's/^  Candidate: //p')"
    newer=0; dpkg --compare-versions "${cand:-0}" gt "$pv" 2>/dev/null && newer=1
    held=0; plex_held && held=1
    run=0; [ -n "$(plex_pid)" ] && run=1
    plex_sessions
    echo "@@PLEX installed=$pv candidate=${cand:--} newer=$newer source=$(plex_source) held=$held running=$run streams=$PX_N"
    [ -z "$PX_XML" ] || printf '@@PLEXNOW %s\n' "$PX_XML"
    exit 0 ;;
  plexupdate)
    # Updates ONLY Plex Media Server, and only when nobody is watching. Checked before AND after the download.
    exec 9>/run/homelab-dashboard-update.lock
    flock -n 9 || { echo "@@BUSY"; exit 75; }
    export DEBIAN_FRONTEND=noninteractive LC_ALL=C
    [ -n "$(plex_version)" ] || { echo "Plex Media Server is not installed here"; exit 2; }
    plex_free || exit 76
    set -- -y -q --no-remove -o DPkg::Lock::Timeout=180 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold
    apt-get update -q -o DPkg::Lock::Timeout=180 || echo "(some package lists could not be fetched - continuing)"
    apt-get "$@" --download-only install --only-upgrade plexmediaserver || exit 1
    plex_free || exit 76
    apt-get "$@" install --only-upgrade plexmediaserver || exit 1
    echo "@@PLEXSTART"
    i=0; up=0; PX_TOKEN=""
    while [ $i -lt 60 ]; do
      [ -n "$(plex_pid)" ] && plex_get /identity >/dev/null && { up=1; break; }
      i=$((i+1)); sleep 2
    done
    echo "@@PLEXVER $(plex_version)"
    [ $up = 1 ] || { echo "@@PLEXDOWN"; exit 1; }
    exit 0 ;;
  plexrepo)
    # Points apt at Plex's current official repository (the old one was retired with Plex 1.43).
    # Same steps as Plex's own guide. The old files are kept, and put back if the new source does not work.
    exec 9>/run/homelab-dashboard-update.lock
    flock -n 9 || { echo "@@BUSY"; exit 75; }
    export DEBIAN_FRONTEND=noninteractive LC_ALL=C
    [ -n "$(plex_version)" ] || { echo "Plex Media Server is not installed here"; exit 2; }
    key=https://downloads.plex.tv/plex-keys/PlexSign.v2.key
    tmp="$(mktemp)"
    if command -v curl >/dev/null 2>&1; then curl -fsSL -m 30 "$key" -o "$tmp"; else wget -q -T 30 -O "$tmp" "$key"; fi \
      || { rm -f "$tmp"; echo "Could not download Plex's signing key"; exit 4; }
    tr -d '\r' < "$tmp" | sed -n '/^-----BEGIN PGP PUBLIC KEY BLOCK/,/^-----END/p' | sed '1,/^$/d; /^-----END/d; /^=/d' | base64 -d > "$tmp.gpg" 2>/dev/null
    [ -s "$tmp.gpg" ] || { rm -f "$tmp" "$tmp.gpg"; echo "Plex's signing key looks wrong"; exit 5; }
    bak="/var/backups/homelab-dashboard-plex-$(date +%Y%m%d-%H%M%S)"
    mkdir -p "$bak" && cp -a /etc/apt/sources.list.d "$bak/" || { echo "Could not make a backup of the apt sources"; exit 6; }
    [ ! -f /etc/apt/sources.list ] || cp -a /etc/apt/sources.list "$bak/"
    [ ! -f "$PLEX_KEYRING" ] || cp -a "$PLEX_KEYRING" "$bak/"
    rm -f /etc/apt/sources.list.d/plex*
    for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list; do
      [ ! -f "$f" ] || sed -i -E 's@^([^#]*(downloads\.plex\.tv/repo|repo\.plex\.tv/deb))@# \1@' "$f"
    done
    mkdir -p /etc/apt/keyrings
    cat "$tmp.gpg" > "$PLEX_KEYRING"; chmod 644 "$PLEX_KEYRING"; rm -f "$tmp" "$tmp.gpg"
    echo "deb [signed-by=$PLEX_KEYRING] https://repo.plex.tv/deb/ public main" > "$PLEX_LIST"; chmod 644 "$PLEX_LIST"
    out="$(apt-get update -q -o DPkg::Lock::Timeout=60 -o Dir::Etc::sourcelist="$PLEX_LIST" -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 2>&1)"
    if [ "$(plex_source)" != ok ]; then
      rm -f /etc/apt/sources.list.d/plex* "$PLEX_KEYRING"
      cp -a "$bak/sources.list.d/." /etc/apt/sources.list.d/
      [ ! -f "$bak/sources.list" ] || cp -a "$bak/sources.list" /etc/apt/sources.list
      [ ! -f "$bak/${PLEX_KEYRING##*/}" ] || cp -a "$bak/${PLEX_KEYRING##*/}" "$PLEX_KEYRING"
      echo "$out" | grep -E '^(E|W|Err):?' | tail -n 3
      echo "apt could not read Plex's repository, so everything was put back as it was"; exit 7
    fi
    echo "@@PLEXSOURCE ok $bak"
    exit 0 ;;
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
