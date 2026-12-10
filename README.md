# MorphyDK Homelab Dashboard

A sleek, self-hosted dashboard for Proxmox homelabs. Python standard library only: no Docker, no pip, no database.
**Nothing is ever installed on the Proxmox host.**

- **Live status** for your services (TCP checks, response time, history)
- **Proxmox auto-discovery** through the API: containers and VMs with CPU, RAM, IP and uptime
- **Console button** that opens the built-in Proxmox web terminal
- **See waiting updates**: every machine shows how many updates (and security fixes) are waiting, checked every 6 hours
- **One-click updates**: `apt update && apt upgrade` on the guests you choose, with live progress per machine
- **Reboot when needed**: machines that need a reboot after an update get a Reboot button
- **In-browser editing**: add, edit, delete and drag cards. Everything is validated and backed up.
- **Self-updating** from GitHub releases, with automatic rollback

## Installation

1. Create a Debian 12/13 LXC in Proxmox (unprivileged, 1 core, 512 MB RAM, 2 GB disk).
2. Copy the files into the container and run **inside the container**:
   ```bash
   bash setup.sh
   ```
   Option 1 installs the dashboard. Option 2 connects it to Proxmox.

### API token (read-only)
In the Proxmox web interface:
1. **Datacenter → Permissions → API Tokens → Add**: User `root@pam`, Token ID `dashboard`, ✓ Privilege Separation. Copy the secret.
2. **Datacenter → Permissions → Add → API Token Permission**: Path `/`, Token `root@pam!dashboard`, Role `PVEAuditor`, ✓ Propagate.

### Updating guests
Press **Set up updates** on a machine in the dashboard and run the command it shows on that machine. It works as root and with sudo:
```bash
curl -fsSL http://DASHBOARD/g | sh
wget -qO- http://DASHBOARD/g | sh     # if curl is missing
```
To remove it again: `curl -fsSL http://DASHBOARD/g | sh -s -- --remove`

Machines you delete in Proxmox are forgotten automatically after 15 minutes.

### Updating the guest scripts
When a release brings a newer guest script, the affected machines show **↻ Update script**. Open it and press **Update scripts**: each machine downloads `guest.sh` from **this GitHub repository** at the exact release tag of your dashboard and replaces its own update script. The SSH key and settings are untouched, and the dashboard can never push code to the machines itself.

## Security

| What | How |
|---|---|
| Proxmox host | Nothing is installed. The dashboard uses an API token with the **PVEAuditor** role (read-only). |
| Proxmox certificate | Pinned to the fingerprint approved during setup. If it changes, the token is never sent. |
| Viewing status | Open on your LAN |
| Editing and updates | Login required (PBKDF2, HttpOnly cookie, SameSite=Strict, CSRF header, max 5 attempts per minute) |
| Access to guests | Only guests you set up. In each guest the key is locked to **one** script (`command=`), only from the dashboard's IP (`from=`), with no terminal or forwarding (`restrict`). The script only knows `hello`, `check` (read-only), `run`, `reboot` and `selfupdate <tag>` (which fetches from this repository only). |
| Updates | `apt-get upgrade --with-new-pkgs`: never removes packages, keeps your config files, respects `apt-mark hold`. Never reboots on its own – only when you press Reboot and confirm. |

**Worst case:** if the dashboard is compromised, an attacker can read status from Proxmox and run `apt upgrade` or a reboot on the guests you set up. The host itself is out of reach.

## Files

| File | Purpose |
|---|---|
| `index.html` | The page |
| `server.py` | Web server, API, Proxmox client |
| `guest.sh` | Prepares a guest for updates (served by the dashboard at `/g`) |
| `setup.sh` | Menu: install, Proxmox connection, password, status |
| `self_update.py` | Updates from GitHub (systemd) |
| `services.json` | Example service list for the first install |

Program files live in `/opt/homelab-dashboard`. Your data (services, password, token, key, backups) lives in `/var/lib/homelab-dashboard` and is never touched by updates.

## Publishing a new version
1. Bump `VERSION` (e.g. `2.1.0`) and upload the files.
2. Create a **release** tagged `v2.1.0`. The tag must match `VERSION`.
3. The dashboard shows "New version available" and updates itself at night if auto-update is on.
