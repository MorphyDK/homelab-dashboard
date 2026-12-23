#!/usr/bin/env bash
# MorphyDK Homelab Dashboard - setup.
# Run as root INSIDE THE DASHBOARD CONTAINER (never on the Proxmox host):
#   bash setup.sh
set -uo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP=/opt/homelab-dashboard
STATE=/var/lib/homelab-dashboard
VERSION="$(cat "$SRC/VERSION" 2>/dev/null || echo "?")"
FILES=(index.html server.py self_update.py VERSION guest.sh setup.sh)

G='\033[1;32m'; C='\033[1;36m'; Y='\033[1;33m'; R='\033[1;31m'; B='\033[1m'; D='\033[2m'; N='\033[0m'
step(){ echo -e "\n${C}==>${N} ${B}$*${N}"; }
ok(){   echo -e "   ${G}✓${N} $*"; }
warn(){ echo -e "   ${Y}!${N} $*"; }
err(){  echo -e "   ${R}✗${N} $*"; }
ask(){  local p="$1" d="${2:-}" a; read -rp "$(echo -e "   ${C}?${N} $p ${D}[${d}]${N}: ")" a; echo "${a:-$d}"; }
yesno(){ local a; read -rp "$(echo -e "   ${C}?${N} $1 ${D}(y/N)${N}: ")" a; [[ "${a,,}" == y* ]]; }
pause(){ read -rp "$(echo -e "\n   ${D}Press Enter to continue…${N}")" _; }
cfg(){ python3 -c "import json,sys;print(json.load(open('$STATE/config.json')).get(sys.argv[1]) or '')" "$1" 2>/dev/null; }

[[ $EUID -eq 0 ]] || { err "Run as root"; exit 1; }
if command -v pct >/dev/null 2>&1; then
  err "This is the Proxmox host. Run setup.sh inside the dashboard container instead:"
  echo -e "     ${C}pct enter <CTID>${N}   (or log in to the container with SSH)"
  exit 1
fi

installed(){ [[ -f "$APP/server.py" && -f "$STATE/config.json" ]]; }
port(){ local p; p="$(cfg port)"; echo "${p:-80}"; }
url(){ local ip p; ip="$(hostname -I | awk '{print $1}')"; p="$(port)"; [[ "$p" == 80 ]] && echo "http://$ip" || echo "http://$ip:$p"; }

# ------------------------------------------------------------------ 1) install

do_install(){
  step "Install or update the dashboard (v$VERSION)"
  for f in "${FILES[@]}"; do [[ -f "$SRC/$f" ]] || { err "Missing $f next to setup.sh"; return 1; }; done

  local defport defrepo
  defport="$(port)"; defrepo="$(cat /etc/homelab-dashboard/update-repo 2>/dev/null || cfg github_repo)"; installed || defrepo="MorphyDK/homelab-dashboard"
  PORT="$(ask "Port" "$defport")"
  [[ "$PORT" =~ ^[0-9]+$ ]] || { err "Invalid port"; return 1; }
  echo -e "   ${D}GitHub repository for dashboard updates. Type - to turn it off.${N}"
  REPO="$(ask "GitHub repository" "${defrepo:--}")"

  step "Packages"
  local need=()
  command -v python3 >/dev/null || need+=(python3)
  command -v ssh >/dev/null || need+=(openssh-client)
  [[ -f /etc/ssl/certs/ca-certificates.crt ]] || need+=(ca-certificates)
  if ((${#need[@]})); then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${need[@]}" >/dev/null \
      || { err "Could not install ${need[*]}"; return 1; }
  fi
  ok "$(python3 --version), $(ssh -V 2>&1 | cut -d, -f1)"

  step "User and files"
  id dashboard >/dev/null 2>&1 || useradd --system --home-dir "$STATE" --no-create-home --shell /usr/sbin/nologin dashboard
  install -d -m 0755 "$APP"
  install -d -m 0750 -o dashboard -g dashboard "$STATE"
  # Everything inside the dashboard's own folder is made as the dashboard user, never as root:
  # then a link planted in there can't lead root to a file somewhere else.
  runuser -u dashboard -- mkdir -p -m 0750 "$STATE/backups"
  if [[ "$SRC" != "$APP" ]]; then
    for f in "${FILES[@]}"; do install -m 0644 "$SRC/$f" "$APP/$f.new" && mv -f "$APP/$f.new" "$APP/$f"; done
  fi
  chmod 0755 "$APP"/*.py "$APP/setup.sh"
  ok "version $(cat "$APP/VERSION") in $APP"

  if [[ -f "$STATE/services.json" ]]; then
    ok "keeping your services"
  elif [[ -f "$APP/services.json" ]] && python3 -m json.tool "$APP/services.json" >/dev/null 2>&1; then
    install -m 0644 -o dashboard -g dashboard "$APP/services.json" "$STATE/services.json"; ok "services moved from version 1"
  elif [[ -f "$SRC/services.json" ]]; then
    install -m 0644 -o dashboard -g dashboard "$SRC/services.json" "$STATE/services.json"; ok "default list installed"
  fi
  rm -f "$APP/services.json" "$APP/install.sh"

  if [[ ! -f "$STATE/id_ed25519" ]]; then
    runuser -u dashboard -- ssh-keygen -q -t ed25519 -N "" -C "homelab-dashboard" -f "$STATE/id_ed25519" \
      || { err "Could not create the SSH key"; return 1; }
  fi
  chown -h dashboard:dashboard "$STATE/id_ed25519" "$STATE/id_ed25519.pub"
  runuser -u dashboard -- chmod 600 "$STATE/id_ed25519"
  python3 "$APP/server.py" --init-config --port-cfg "$PORT" --github-repo "$REPO" >/dev/null
  # Which repo code may be installed from: root-owned, so the web process can never change it.
  [[ "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || REPO="-"
  install -d -m 0755 -o root -g root /etc/homelab-dashboard
  printf '%s\n' "$REPO" > /etc/homelab-dashboard/update-repo.new && chmod 0644 /etc/homelab-dashboard/update-repo.new \
    && mv -f /etc/homelab-dashboard/update-repo.new /etc/homelab-dashboard/update-repo
  install -d -m 0700 -o root -g root /var/lib/homelab-dashboard-update
  ok "key and configuration ready"

  step "Systemd"
  cat > /etc/systemd/system/homelab-dashboard.service <<EOF
[Unit]
Description=MorphyDK Homelab dashboard
After=network-online.target
Wants=network-online.target

[Service]
User=dashboard
Group=dashboard
Environment=HOME=$STATE
WorkingDirectory=$STATE
ExecStart=/usr/bin/python3 $APP/server.py
Restart=always
RestartSec=3
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=$STATE

[Install]
WantedBy=multi-user.target
EOF
  cat > /etc/systemd/system/homelab-dashboard-update.service <<EOF
[Unit]
Description=MorphyDK Homelab dashboard - update from GitHub
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 $APP/self_update.py
EOF
  cat > /etc/systemd/system/homelab-dashboard-update.path <<EOF
[Unit]
Description=MorphyDK Homelab dashboard - update requested from the page

[Path]
PathExists=$STATE/update-request

[Install]
WantedBy=multi-user.target
EOF
  cat > /etc/systemd/system/homelab-dashboard-update.timer <<EOF
[Unit]
Description=MorphyDK Homelab dashboard - nightly update

[Timer]
OnCalendar=*-*-* 04:20
RandomizedDelaySec=30m
Persistent=true

[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload
  systemctl enable --now homelab-dashboard-update.path homelab-dashboard-update.timer >/dev/null 2>&1
  systemctl enable homelab-dashboard >/dev/null 2>&1
  systemctl restart homelab-dashboard
  sleep 2
  systemctl is-active --quiet homelab-dashboard && ok "running" || { err "Did not start: journalctl -u homelab-dashboard -n 30"; return 1; }

  if [[ -z "$(cfg password_hash)" ]]; then
    step "Password"
    echo -e "   ${D}Used to edit and run updates from the page. Anyone on your LAN can view the status.${N}"
    do_password_inner
  fi
  if [[ -z "$(cfg pve_token_id)" ]] && yesno "Connect to Proxmox now?"; then
    do_connect
  fi
  echo -e "\n   ${G}${B}Done!${N} Open ${C}$(url)${N} and press Ctrl+F5."
  if [[ "$SRC" != "$APP" ]]; then
    echo -e "   ${D}From now on, start the menu with: ${N}${C}bash $APP/setup.sh${N}"
  fi
}

# ------------------------------------------------------------------ 2) Proxmox

do_connect(){
  step "Connect to Proxmox (read-only)"
  installed || { err "Install first (menu option 1)"; return 1; }
  cat <<EOF

   $(echo -e "${B}Create an API token in the Proxmox web interface${N} - nothing is installed on the host:")

   1. Datacenter → Permissions → API Tokens → Add
        User: $(echo -e "${C}root@pam${N}")   Token ID: $(echo -e "${C}dashboard${N}")   ✓ Privilege Separation
        Press Add and $(echo -e "${B}copy the Secret${N}") (it is shown only once)

   2. Datacenter → Permissions → Add → API Token Permission
        Path: $(echo -e "${C}/${N}")   API Token: $(echo -e "${C}root@pam!dashboard${N}")   Role: $(echo -e "${C}PVEAuditor${N}")   ✓ Propagate

   PVEAuditor can only read. The token cannot change, start or delete anything.

EOF
  local defurl; defurl="$(cfg pve_url)"; defurl="${defurl:-https://192.168.0.100:8006}"
  local u t s
  u="$(ask "Proxmox address" "$defurl")"
  t="$(ask "Token ID" "root@pam!dashboard")"
  read -rsp "$(echo -e "   ${C}?${N} Secret (hidden, paste with right-click): ")" s; echo
  local out; out="$(printf '%s\n%s\n%s\n' "$u" "$t" "$s" | python3 "$APP/server.py" --pve-connect 2>&1)"
  if [[ "$out" == *"✓"* ]]; then
    ok "${out##*✓ }"
    echo -e "   ${D}The certificate fingerprint is pinned:${N}"
    echo -e "   ${D}$(grep FINGERPRINT <<<"$out" | cut -d= -f2)${N}"
    echo -e "   ${D}(compare under <node> → System → Certificates)${N}"
    systemctl restart homelab-dashboard
  else
    err "${out#✗ }"
  fi
}

# ------------------------------------------------------------------ 3) password

do_password_inner(){
  local a b
  while true; do
    read -rsp "$(echo -e "   ${C}?${N} New password (at least 8 characters): ")" a; echo
    read -rsp "$(echo -e "   ${C}?${N} Repeat: ")" b; echo
    [[ ${#a} -lt 8 ]] && { err "Too short"; continue; }
    [[ "$a" != "$b" ]] && { err "Passwords do not match"; continue; }
    printf '%s\n' "$a" | python3 "$APP/server.py" --set-password >/dev/null && ok "Saved - everyone has been logged out" || err "Could not save"
    return 0
  done
}
do_password(){ step "Change password"; installed || { err "Install first"; return 1; }; do_password_inner; }

# ------------------------------------------------------------------ 4) status

do_status(){
  step "Status"
  installed || { err "Not installed yet"; return 1; }
  systemctl is-active --quiet homelab-dashboard && ok "The dashboard is running: $(url)" || err "The dashboard is not running"
  ok "Version $(cat "$APP/VERSION") · GitHub: $(cfg github_repo || true)"
  python3 - "$(port)" <<'EOF'
import json, sys, urllib.request
G, R, Y, D, N = "\033[1;32m", "\033[1;31m", "\033[1;33m", "\033[2m", "\033[0m"
try:
    px = json.load(urllib.request.urlopen(f"http://127.0.0.1:{sys.argv[1]}/api/proxmox", timeout=20))
except Exception as e:
    print(f"   {R}✗{N} Cannot query the dashboard: {e}"); sys.exit()
if not px.get("configured"):
    print(f"   {Y}!{N} Proxmox is not connected (menu option 2)"); sys.exit()
if px.get("error"):
    print(f"   {R}✗{N} Proxmox: {px['error']}")
if px.get("guests"):
    print(f"   {G}✓{N} Proxmox {px['node']['name']}: {len(px['guests'])} guests")
    for g in px["guests"]:
        mark = f"{G}✓ ready for updates{N}" if g.get("enrolled") else f"{D}not set up for updates{N}"
        print(f"     {g['type'].upper():4} {g['id']:<5} {g['name']:<18} {g['status']:<8} {mark}")
EOF
}

do_https_off() {
  installed || { err "The dashboard is not installed"; return; }
  python3 "$APP/server.py" --https-off >/dev/null && systemctl restart homelab-dashboard \
    && ok "HTTPS is off. Open http://$(hostname -I | awk '{print $1}')$( [[ "$(port)" == 80 ]] || echo ":$(port)" ) again" \
    || err "Could not turn HTTPS off"
}

do_2fa_off() {
  installed || { err "The dashboard is not installed"; return; }
  step "Turn off two-factor login"
  echo -e "   ${D}For when you have lost both your phone and your backup codes.${N}"
  echo -e "   ${D}You then log in with your password only, and can set it up again with a new phone.${N}"
  yesno "Turn it off?" || return
  local out; out="$(python3 "$APP/server.py" --2fa-off 2>&1)" && ok "$out" || err "$out"
}

# ------------------------------------------------------------------ menu

while true; do
  clear
  echo -e "${C}${B}  MorphyDK Homelab Dashboard${N}  ${D}setup v$VERSION · $(hostname)${N}"
  echo -e "${D}  ─────────────────────────────────────────────${N}"
  echo -e "  ${B}1${N}) Install or update the dashboard"
  echo -e "  ${B}2${N}) Connect to Proxmox (API token)"
  echo -e "  ${B}3${N}) Change password"
  echo -e "  ${B}4${N}) Status"
  echo -e "  ${B}5${N}) Turn off HTTPS ${D}(if the page won't open)${N}"
  echo -e "  ${B}6${N}) Turn off two-factor login ${D}(lost phone and backup codes)${N}"
  echo -e "  ${B}q${N}) Quit"
  echo
  read -rp "$(echo -e "  ${C}Choose:${N} ")" choice
  case "$choice" in
    1) do_install; pause ;;
    2) do_connect; pause ;;
    3) do_password; pause ;;
    4) do_status; pause ;;
    5) do_https_off; pause ;;
    6) do_2fa_off; pause ;;
    q|Q) echo; exit 0 ;;
  esac
done
