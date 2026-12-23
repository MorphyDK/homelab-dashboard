<div align="center">

<img src="docs/banner.png" alt="MorphyDK’s Homelab Dashboard" width="100%">

<br>

# MorphyDK’s Homelab Dashboard

**Your whole Proxmox homelab on one gorgeous page — and every machine updated with one click.**

<br>

[![Release](https://img.shields.io/github/v/release/MorphyDK/homelab-dashboard?style=for-the-badge&color=8b5cf6&label=release)](https://github.com/MorphyDK/homelab-dashboard/releases)
[![Proxmox VE](https://img.shields.io/badge/Proxmox%20VE-8%20%7C%209-E57000?style=for-the-badge&logo=proxmox&logoColor=white)](https://www.proxmox.com/)
[![Python](https://img.shields.io/badge/Python-3%20stdlib%20only-3776AB?style=for-the-badge&logo=python&logoColor=white)](#-under-the-hood)
[![Dependencies](https://img.shields.io/badge/dependencies-zero-22c55e?style=for-the-badge)](#-under-the-hood)
[![License](https://img.shields.io/badge/license-MIT-0ea5e9?style=for-the-badge)](LICENSE)

<br>

[**Features**](#-features) ·
[**How updates work**](#-how-one-click-updates-work) ·
[**Install**](#-installation--step-by-step) ·
[**Security**](#-security-model) ·
[**FAQ**](#-faq) ·
[**Troubleshooting**](#-troubleshooting)

</div>

<br>

<div align="center">
<img src="docs/update-demo.gif" alt="One-click updates across four machines" width="92%">
<br>
<sub><b>One click → every selected machine runs <code>apt update && apt upgrade</code>, with live progress, package lists and a reboot hint at the end.</b></sub>
</div>

<br>

## ✨ Features

<table>
<tr>
<td width="50%" valign="top">

### 📡 Live status
TCP checks of every service with response time and history. The **Services** counter shows how many respond: hover to see what is down, click to show only those.

### 🖥️ Proxmox auto-discovery
All containers and VMs appear by themselves through the Proxmox API: CPU, RAM, IP, uptime, running/stopped. Your own services stay separate cards you arrange yourself.

### ⬆️ One-click updates
See how many updates (and **security** updates) wait on each machine. Press **Update**: only machines with updates are ticked. Watch it live.

### ▶️ Plex, without cutting anyone off
Version, *update available* and who is watching. Update **only Plex** in one click. While anyone watches, Plex itself waits and nothing is restarted, but the machine's other updates (security too) still go in.

### 🛡 Backups at a glance
When each machine was last backed up: green when fresh, red when a backup **failed**. Add a **Proxmox Backup Server** card and see if they can be trusted too: verified or damaged, space left and when it is full, cleanup and failed jobs.

### 🧹 Clean up and reboot
A **🧹 removable** chip when `apt autoremove` would free old kernels or libraries, and a **⟳ Reboot** button after a kernel update (Debian and Ubuntu). Nothing ever reboots on its own.

### ⏻ Turn your NAS on
A NAS that is off gets a green **Turn on** button (Wake-on-LAN). The MAC address is found by itself while the NAS is on. Switch WOL on in the NAS once. Services, containers and VMs don't get it: they are not machines you can wake.

### 🔒 HTTPS and two-factor login
Optional. Its own certificate, trusted once per device. You can't lock yourself out. Add **two-factor login** (2FA) with an app on your phone and backup codes. Save the whole dashboard as **one locked backup file**.

### 🚀 Self-updating, with what's new
Updates itself from GitHub at night, with automatic rollback. A glowing **New version** button shows the release notes, and after an update you are greeted with them.

</td>
<td width="50%" valign="top">

### 💾 Storage and disk health
Every Proxmox storage with a fill bar (amber at 85 %, red at 95 %) and a disk chip (*✓ 3 disks healthy*) that turns red if a disk's SMART health fails.

### 🟧 Proxmox host: updates and uptime
How many updates wait for the **host itself**, when a new kernel needs a **reboot**, and how available it has been over 30 days (*99.96 %*, hover for the outages). Read-only: the host is never touched.

### 🗄 NAS over SNMP
**Synology:** health, DSM version, temperature, every drive, pools and volumes; a crashed disk or degraded pool turns it red. **QNAP, TrueNAS, Unraid, ASUSTOR …:** online, uptime and space per volume.

### 🔋 UPS and Pi-hole at the top
Battery, runtime, load and voltage from your UPS card, live during a power cut, with every outage logged. Next to it: Pi-hole's queries, blocked and clients (v6).

### 🔔 Notifications on your phone
Through the free [ntfy](https://ntfy.sh) app: a service down for 2 minutes, a failing disk, a power cut, a stopped machine, updates waiting. One fault, one message, with what else it took down. **🕘 History** keeps the last 30 days, also without the app.

### 📱 An app on your phone
Add it to your home screen and it opens full screen with its own icon.

### ⌨️ Console button
Opens the Proxmox web terminal for that exact guest.

### ✏️ Arrange it your way
Unlock with Edit, drag cards and whole sections, change a card's type, lock again. Fold away sections. One switch makes it private. Six themes per device: **Midnight**, **Light**, **Windows 11**, **Matrix**, **Fire** and **Christmas** 🎄

</td>
</tr>
</table>

> [!IMPORTANT]
> **Nothing is ever installed on your Proxmox host.** The dashboard lives in its own small LXC container and only *reads* from Proxmox with a read-only API token.

<br>

## 📸 Screenshots

<div align="center">

<img src="docs/overview.png" alt="Overview" width="100%">
<sub><b>The overview</b> — the Proxmox node, every guest, waiting updates and security fixes at a glance</sub>

<br><br>

<img src="docs/services.png" alt="Services" width="100%">
<sub><b>Your services</b> — grouped, searchable, with live up/down status</sub>

<br><br>

| Update plan | Running | Done |
|:---:|:---:|:---:|
| <img src="docs/update-plan.png" alt="Update plan"> | <img src="docs/update-running.png" alt="Update running"> | <img src="docs/update-done.png" alt="Update done"> |
| Choose which machines | Live progress per machine | Summary + reboot hint |

| Edit mode | Edit a card |
|:---:|:---:|
| <img src="docs/edit-mode.png" alt="Edit mode"> | <img src="docs/edit-dialog.png" alt="Edit dialog"> |

<br>

<img src="docs/header.png" alt="Pi-hole and UPS at the top" width="100%">
<sub><b>At the top</b> — Pi-hole's numbers and the UPS next to the clock, and the 🔔 Notifications button</sub>

<br><br>

<img src="docs/nas.png" alt="NAS cards" width="100%">
<sub><b>NAS cards</b> — a NAS that is off gets a <b>Turn on</b> button; a Synology shows health, drives and pools; any other NAS (here a QNAP) shows that it answers, uptime and space</sub>

<br><br>

| Notifications | What's new |
|:---:|:---:|
| <img src="docs/notifications.png" alt="Choose which cards send notifications"> | <img src="docs/whatsnew.png" alt="What's new after an update"> |
| A green ✓ sends, a red ✕ stays quiet | The release notes greet you after every update |

<br>

<img src="docs/themes.png" alt="The six themes: Midnight, Light, Windows 11, Matrix, Fire and Christmas" width="100%"><br>
<sub><b>Six themes</b> — Midnight, Light, Windows 11 · Matrix, Fire and Christmas, chosen per device in Page settings</sub>

</div>

<br>

## 🔋 UPS card

<div align="center">
<img src="docs/ups.png" alt="UPS card during a power cut" width="100%">
<sub><b>During a power cut</b> — the UPS panel at the top turns amber, the battery drains live, a banner appears, and it turns red when the battery gets low</sub>
</div>

<br>

If your UPS has a network card (Eaton Network-M2/M3, APC Network Management Card, CyberPower RMCARD, …) the dashboard shows it as a slim panel at the top of the page, between the title and the clock:

- **Charge, runtime left, load, input voltage and battery state**, read every 10 seconds, also when nobody has the page open.
- **Always visible at the top**, also on your phone, plus a **banner and a notification** when the power goes.
- **Every power cut is logged**: when it started, how long it lasted and how low the battery went.
- Several UPSes are fine: each gets its own panel.

It uses the standard **UPS-MIB (RFC 1628)** over **SNMP v1/v2c**, which almost every UPS network card speaks. It is a tiny SNMP reader written in plain Python, so still zero dependencies.

> [!NOTE]
> **The dashboard only reads the UPS. It never shuts anything down.** Keep using your shutdown tool (NUT, PVE-UPS, the UPS vendor's software) for that. The dashboard just shows you what is happening.

<br>

## 🧠 How one-click updates work

This is the part worth understanding properly, so here is all of it.

### The big picture

```mermaid
flowchart LR
    B["🧑‍💻 Your browser"] -- "HTTP, login required<br>to change anything" --> D

    subgraph LXC["📦 Dashboard container (LXC)"]
        D["server.py<br>Python stdlib only"]
    end

    D -- "HTTPS · read-only token<br>PVEAuditor · pinned certificate" --> P["🟧 Proxmox VE host<br><b>nothing installed</b>"]
    D -- "SSH with a locked key<br>can only run ONE script" --> G1["🐧 Guest: pi-hole"]
    D -- "SSH with a locked key" --> G2["🐧 Guest: nextcloud"]
    D -- "SSH with a locked key" --> G3["🐧 Guest: immich"]

    G1 & G2 & G3 -.->|"selfupdate: fetch guest.sh<br>at an exact release tag"| GH["🐙 GitHub<br>this repository"]
```

There are **two separate connections**, and they have nothing to do with each other:

| Connection | Used for | What it can do |
|---|---|---|
| **Dashboard → Proxmox API** | Showing the node and the list of guests (CPU, RAM, IP, status) | **Only read.** The token has the `PVEAuditor` role. It cannot start, stop, change or delete anything. |
| **Dashboard → each guest over SSH** | Counting waiting updates, running updates, rebooting | **Only run one script**, and only on guests *you* set up. |

The Proxmox host is never used to reach the guests. The dashboard talks to each guest directly over your network.

### What “Set up updates” does on a guest

When you press **Set up updates** on a machine, the dashboard shows you **one command** to run on that machine (as root or with sudo):

```bash
curl -fsSL http://DASHBOARD-IP/g | sh
# or, if curl is missing:
wget -qO- http://DASHBOARD-IP/g | sh
```

That command downloads [`guest.sh`](guest.sh) from *your* dashboard, already filled in with your dashboard’s public key and IP. It then does **exactly three things**:

1. **Installs one small script** at `/usr/local/sbin/homelab-dashboard-update`.
2. **Adds one line** to `/root/.ssh/authorized_keys`:
   ```text
   command="/usr/local/sbin/homelab-dashboard-update",from="192.168.1.50",restrict ssh-ed25519 AAAA… homelab-dashboard
   ```
3. **Makes sure an SSH server is running.** If none exists, it installs `openssh-server`.

That’s all. No agent, no service, no daemon, nothing that runs in the background.

### Why that one key line is so safe

Each part of that `authorized_keys` line locks the key down:

| Option | Effect |
|---|---|
| `command="…/homelab-dashboard-update"` | Whatever the dashboard asks for, SSH **always** runs this script and nothing else. The dashboard **cannot** get a shell. |
| `from="<dashboard IP>"` | The key only works when it comes from the dashboard’s IP. A stolen key is useless from anywhere else. |
| `restrict` | No terminal, no port forwarding, no agent forwarding, no X11, no file transfer (scp/sftp). |

### Everything the script can do (the complete list)

The script reads the word the dashboard sent and accepts **only these ten**. Anything else is answered with `Rejected`.

| Command | What it does | Changes anything? |
|---|---|---|
| `hello` | Replies with the script version and hostname. Used for *Test and save*. | ❌ No |
| `check` | Runs `apt-get update`, then **simulates** an upgrade (`apt-get -s upgrade`) and **counts** waiting packages and security updates. Also simulates `apt-get -s autoremove` to list packages that are no longer needed, reports if a reboot is pending, and the machine's own uptime (a VM that reboots from inside keeps its Proxmox uptime). | ❌ Installs and removes nothing |
| `count` | Like `check`, but without `apt-get update`: only **counts** again from the package lists already on the machine. Used every 10 minutes for machines that have updates waiting. | ❌ Installs and removes nothing |
| `run` | `apt-get update` + `apt-get upgrade --with-new-pkgs` (non-interactive). If Plex is in use on the machine, Plex keeps its version and everything else is updated. | ✅ Installs updates |
| `autoremove` | `apt-get autoremove` (no `--purge`). Only sent when **you** press the 🧹 *removable* chip and confirm the list of packages. | ✅ Removes unused packages |
| `reboot` | Reboots the machine. Only sent when **you** press *Reboot* and confirm. | ✅ Reboots |
| `plex` | Reports the Plex version, the waiting version, the apt source and what is playing right now. | ❌ No |
| `plexupdate` | Updates **only** `plexmediaserver`, and refuses while anyone is watching. Only sent when **you** press *Update Plex*. | ✅ Updates and restarts Plex |
| `plexrepo` | Sets up Plex's current official apt repository and signing key. Only sent when **you** press *Set up Plex's update source*. | ✅ Changes the apt source for Plex |
| `selfupdate vX.Y.Z` | Downloads `guest.sh` from **this GitHub repository at that exact release tag**, checks it, and replaces the script. | ✅ Replaces the script |

How `run` is made safe:

- `upgrade`, **never** `dist-upgrade` / `full-upgrade` → it **never removes** packages.
- `--with-new-pkgs` → new dependencies (e.g. a new kernel) can be added, but nothing is taken away.
- `--force-confold` → **your config files are kept**. A package never overwrites a file you changed.
- `apt-mark hold` is respected → packages you have pinned stay where they are.
- A lock (`flock`) prevents two runs at once, and apt waits politely for other apt processes instead of failing.
- It **never reboots on its own**. If `/var/run/reboot-required` exists you get a hint and a button.

How `autoremove` is kept separate and safe:

- It is **never** part of *Update*. It only runs when you press the 🧹 chip on a machine, after you have seen exactly which packages will go.
- It only removes packages that apt itself marks as no longer needed (typically old kernels and libraries left over after updates). Packages you installed yourself are never touched.
- **No `--purge`**, so configuration files are kept. The machine is not rebooted.

How the Plex commands are made safe:

- **The lock sits on the machine, not in the browser.** The script asks Plex who is watching before *and* after the download, and stops if anyone is. Paused streams count too. If Plex runs but does not answer, that counts as *in use*.
- **The normal update goes on, Plex waits.** If anyone is watching (or Plex does not answer), the machine's other updates, security updates included, are installed, but the Plex package keeps its version and the update may not restart any service, so nobody is cut off. Plex itself is updated the next time nobody is watching.
- **No Plex token in the dashboard.** The script reads Plex's own token on the Plex machine, uses it there against `127.0.0.1`, and never sends it anywhere.
- What is playing, and who is watching, is only shown when you are logged in. Visitors only see the number.
- `plexrepo` follows [Plex's own guide](https://support.plex.tv/articles/235974187-enable-repository-updating-for-supported-linux-server-distributions/). The old apt files are saved in `/var/backups/` on the machine, and put back automatically if apt cannot read the new source.
- Good to know: only streams are counted. A DVR recording with nobody watching does not lock the update. Only public Plex releases are offered, not Plex Pass early versions.

How `selfupdate` is made safe:

- The tag must look exactly like `v1.2.3`. Nothing else is accepted.
- The repository comes from `/etc/homelab-dashboard-update.conf` **on the guest**, written during setup. The dashboard cannot change it.
- The script is fetched from `raw.githubusercontent.com/<repo>/<tag>/guest.sh`, **never** from the dashboard. A compromised dashboard can’t push its own code to your machines.
- The download must be a bash script that contains `homelab-dashboard-update`, or it is thrown away.
- Only the script is replaced. The SSH key and its locks are not touched.

### The update flow, step by step

```mermaid
sequenceDiagram
    autonumber
    participant You
    participant Dash as Dashboard
    participant Guest as Each selected guest

    Note over Dash,Guest: Every hour (and after each run)
    Dash->>Guest: ssh … check
    Guest-->>Dash: @@PENDING 5 2  (5 updates, 2 security)
    Dash-->>You: chips on the cards + counter on the Update button

    You->>Dash: Update → choose machines → Start
    loop one machine at a time
        Dash->>Guest: ssh … run
        Guest-->>Dash: live apt output (downloading, unpacking, setting up…)
        Dash-->>You: progress bar + current package
    end
    Dash-->>You: ✓ summary (machines, packages, time) + reboot hint
    You->>Dash: Reboot (optional, you confirm)
    Dash->>Guest: ssh … reboot
```

### Removing it from a guest

```bash
curl -fsSL http://DASHBOARD-IP/g | sh -s -- --remove
```

This deletes the script, the config file and the dashboard’s line in `authorized_keys`. Nothing else was ever changed.

<br>

## 📋 Requirements

| | |
|---|---|
| **Proxmox VE** | 8 or 9 (tested on 9.x) |
| **Dashboard** | One small LXC container: Debian 12 or 13, 1 core, 512 MB RAM, 2 GB disk |
| **Guests to update** | Debian or Ubuntu (anything with `apt`), containers or VMs, reachable by the dashboard on TCP 22 |
| **Guests that are VMs** | Install `qemu-guest-agent` if you want the IP shown automatically (optional) |
| **Browser** | Any modern browser on your LAN |
| **Internet** | Only for apt on the guests and GitHub for updates. No cloud account, no tracking. |

<br>

## 🛠️ Installation — step by step

### Step 1 · Create the container

In the Proxmox web UI press **Create CT** (top right):

| Tab | Setting |
|---|---|
| General | Hostname `dashboard`, ✓ **Unprivileged container**, set a root password |
| Template | `debian-12-standard` or `debian-13-standard` (download it first under *local → CT Templates → Templates*) |
| Disks | 2 GB |
| CPU | 1 core |
| Memory | 512 MB, swap 512 MB |
| Network | **Static IP** is recommended, e.g. `192.168.1.50/24` with your gateway. The guests lock their key to this IP. |
| DNS | Use host settings |

Finish, then select the container → **Options → Start at boot: Yes** → **Start**.

> [!TIP]
> Give the dashboard a fixed IP (static, or a DHCP reservation in your router). If the IP changes later, the guests will refuse it and you have to run *Set up updates* again.

### Step 2 · Install the dashboard

Open the container’s **Console** in Proxmox, log in as `root`, and run:

```bash
apt update && apt install -y curl
TAG=$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/MorphyDK/homelab-dashboard/releases/latest | sed 's#.*/##')
mkdir -p hd && curl -fsSL "https://github.com/MorphyDK/homelab-dashboard/archive/refs/tags/$TAG.tar.gz" | tar xz -C hd --strip-components=1
bash hd/setup.sh
```

This fetches the newest **release**, so you always install a tested version.

You get a menu:

```text
  MorphyDK Homelab Dashboard  setup v2.x · dashboard
  ─────────────────────────────────────────────
  1) Install or update the dashboard
  2) Connect to Proxmox (API token)
  3) Change password
  4) Status
  5) Turn off HTTPS (if the page won't open)
  6) Turn off two-factor login (lost phone and backup codes)
  q) Quit
```

Choose **1**. It asks for:

- **Port** — press Enter for `80`.
- **GitHub repository** — press Enter for `MorphyDK/homelab-dashboard` (where updates come from). Type `-` to turn updates off.
- **A password** — at least 8 characters. You need it to edit and to run updates. Viewing is open on your LAN.

Then it asks *“Connect to Proxmox now?”* — answer `y` and keep reading.

> [!NOTE]
> `setup.sh` refuses to run on the Proxmox host. That is on purpose.
> Later, start the menu again with `bash /opt/homelab-dashboard/setup.sh`.

### Step 3 · Create the read-only Proxmox API token

Do this in the Proxmox web UI. It takes one minute, and nothing is installed on the host.

**3a · Create the token**

1. **Datacenter → Permissions → API Tokens → Add**
2. **User:** `root@pam` · **Token ID:** `dashboard` · ✓ **Privilege Separation** (leave it checked)
3. Press **Add** and **copy the Secret**. It is shown **only once**.

**3b · Give it read-only rights**

1. **Datacenter → Permissions → Add → API Token Permission**
2. **Path:** `/` · **API Token:** `root@pam!dashboard` · **Role:** `PVEAuditor` · ✓ **Propagate**
3. Press **Add**.

`PVEAuditor` is Proxmox’s built-in read-only role. With *Privilege Separation* on, the token has **only** that role, not root’s rights.

**3c · Paste it into setup**

Back in the container console, the setup asks:

```text
? Proxmox address [https://192.168.1.100:8006]:
? Token ID [root@pam!dashboard]:
? Secret (hidden, paste with right-click):
```

The dashboard connects, shows the **certificate fingerprint** and **pins** it. If the certificate ever changes (or someone sits in the middle), the token is **never sent**. You can compare the fingerprint under *your node → System → Certificates*.

> [!TIP]
> **VMs show “IP unknown”?** Containers report their IP by themselves, but VMs need the guest agent:
> install `qemu-guest-agent` in the VM, and turn on *VM → Options → QEMU Guest Agent*, then reboot the VM.
> If it still doesn’t show on Proxmox VE 9, add one more API token permission on `/` with a role that includes `VM.GuestAgent.Audit`.
> You can always type the IP yourself in *Set up updates*.

### Step 4 · Open the dashboard

Go to `http://<dashboard-ip>` and press **Ctrl+F5** the first time.
Your Proxmox node and all guests show up automatically. Press **Log in** (top right) to edit and update.

### Step 5 · Set up updates on your machines

For each machine you want to update from the dashboard:

1. Press **Set up updates** on its card.
2. Copy the command shown and run it **on that machine** (Proxmox console, SSH, whatever you like):
   ```bash
   curl -fsSL http://<dashboard-ip>/g | sh
   ```
   It works as root and with `sudo` (for example on Ubuntu or Proxmox Backup Server, where you log in as a normal user).
3. Back in the dashboard, check the IP and press **Test and save**.

The card now shows **Update**, and within a few seconds a chip like **↑ 5 updates** or **✓ up to date**.

> [!TIP]
> **Fastest way for many LXC containers:** from the **Proxmox host shell** you can run it in every running container in one go, without installing anything on the host:
> ```bash
> for id in $(pct list | awk 'NR>1 && $2=="running"{print $1}'); do
>   echo "== CT $id"; pct exec $id -- sh -c 'command -v curl >/dev/null || (apt-get update -qq && apt-get install -y -qq curl); curl -fsSL http://<dashboard-ip>/g | sh'
> done
> ```
> Then press **Set up updates → Test and save** for each one in the dashboard.

### Step 6 · Firewall (only if you use VLANs)

If a guest is on a different VLAN or subnet than the dashboard, your router/firewall must allow:

| From | To | Port | Why |
|---|---|---|---|
| Guest | Dashboard IP | TCP **80** | To download the setup command (`/g`), only once |
| Dashboard IP | Guest | TCP **22** | SSH for check / update / reboot |
| Dashboard IP | Proxmox host | TCP **8006** | Proxmox API |
| Dashboard IP | UPS network card | UDP **161** | SNMP, only if you add a UPS card |
| Dashboard IP | NAS | UDP **161** | SNMP, only if you add a NAS card |
| Dashboard IP | Proxmox Backup Server | TCP **8007** | PBS API, only if you add a backup server card |
| Dashboard IP | Pi-hole | TCP **80** (or 443) | Pi-hole API, only if you add a Pi-hole panel |
| Dashboard IP | Internet (ntfy.sh) | TCP **443** | Phone notifications, only if you turn them on |

On UniFi for example: *Settings → Security → Firewall* with two rules between the two zones.

### Step 7 · Add your services

Press **Edit** (top right). Now you can:

- **+ Add** a card: name, address (e.g. `192.168.1.30:32400`), link, icon, group.
- **Drag** cards around, or between groups.
- Move whole sections with **↑ ↓**, the **Proxmox section** included, so you decide what comes first.
- Rename groups, change the page title, subtitle and **page width** (Normal, Wide, Full) under **page settings**.
- Turn **“Update the dashboard automatically at night (from GitHub)”** on or off.

Press **🔒 Lock** when you are done. Every save is validated, and the last versions are kept in `/var/lib/homelab-dashboard/backups/`.

### Step 8 · Add your NAS (optional)

Works with any NAS that speaks SNMP. A **Synology** shows the most: health, DSM version, temperature, every drive, storage pools and volumes. Any **other NAS** (QNAP, TrueNAS, Unraid, ASUSTOR, OpenMediaVault …) shows that it answers, what it is, its uptime and the space used on each volume. Disk and pool health are not part of standard SNMP, so for those the card does not claim anything about them.

1. Turn SNMP on in the NAS. Synology: **Control Panel → Terminal & SNMP → SNMP** → tick **Enable SNMP service** and **SNMPv1, SNMPv2c service**, set a community (often `public`) → **Apply**. QNAP: **Control Panel → Network & File Services → SNMP**. TrueNAS: **System Settings → Services → SNMP**.
2. In the dashboard: **Edit → + Add card → Type: NAS (SNMP)**. An existing card can also be switched to this type.
3. Fill in the **IP of the NAS**, the **community** and the **SNMP version**, press **Test connection**, then **Save**.

Like the UPS, it only reads. Nothing is installed on the NAS.

### Step 9 · Add your Proxmox Backup Server (optional)

The guide is also in the card's own window, so you can follow it there.

1. In the backup server: **Configuration → Access Control → API Token → Add**. User `root@pam`, Token Name `dashboard`. Copy the **Secret**: it is shown only once.
2. Same place: **Permissions → Add → API Token Permission**. Path `/`, API Token `root@pam!dashboard`, Role `Audit`. Audit can only look; it cannot change, delete or restore a backup.
3. In the dashboard: **Edit → + Add card → Type: Proxmox Backup Server**, or open the card you already have and change its type.
4. Paste the token name and the secret and press **Test connection**. It tells you exactly what is missing, for example if you forgot step 2. Then **Save**.

The backup server then joins the **Proxmox host card**: the host on top, the backup server below, in one frame. Click the top half for Proxmox and the lower half for the backup server. Without a backup server the host card looks as it always did. With more than four datastores you see the ones with a problem and the fullest first. In **Edit** the backup server shows in its group, so you can change or delete it.

| On the card | Means |
|---|---|
| **Verified 93 %** · 112 of 120 | The backup server has read the backups back and found no damage. New ones wait for the next verify job |
| **Verified 0 %** in amber | Nothing has been checked. Add a job: the datastore → **Verify Jobs → Add** |
| **2 damaged** in red | These backups can't be trusted. Hover to see which |
| **Cleanup 6h ago** · next Sat | Garbage collection has run, so the space of deleted backups is freed |
| **full in ~8 mo.** | The backup server's own estimate |

With [notifications](#step-12--notifications-on-your-phone-optional) on, you are told about damaged backups, a datastore over 90 %, failed jobs, and a backup server that stops answering.

### Step 10 · Add your UPS (optional)

1. On the UPS network card's own web page, make sure **SNMP is on** (v1 or v2c) with a **read-only community**, often `public`.
2. In the dashboard: **Edit → + Add card → Type: UPS (network card, SNMP)**.
3. Fill in the **IP of the UPS network card**, the **community** and the **SNMP version**. Port `161` is the default.
4. Press **Test connection**. You should see the model, the charge and *on mains*. The name is filled in for you.
5. Optionally put the card's web page in *Web page of the UPS card*, so clicking the card opens it.
6. Press **Save**. The UPS appears at the top of the page. In Edit mode it also shows as a small card in its group, so you can edit or delete it.

The community is only shown to someone who is logged in. Visitors on your LAN see the UPS status, not the community.

### Step 11 · Add your Pi-hole (optional, Pi-hole v6)

1. In Pi-hole: **Settings → Web interface / API** → switch **Basic** to **Expert** → **Configure app password**. Copy it: it is shown only once.
2. In the dashboard: **Edit** → the pencil on your **Pi-hole card**. No Pi-hole card yet? Add an ordinary service card with the Pi-hole's address (e.g. `http://192.168.1.4/admin`) and the icon `pi-hole`.
3. Tick **Show Pi-hole's numbers at the top of the page** and paste the **app password**.
4. Press **Test connection**. You should see *Blocking enabled* and today's numbers. Then **Save**.

Like the UPS, the card then moves to the top: it is hidden in its group and only shown there in **Edit**. Click the panel to open Pi-hole. Untick the switch to get the card back; the app password is deleted too.

The panel shows the share of queries blocked today, the number of queries and blocked queries, active clients and the domains on your block lists. It is read every 30 seconds. The app password stays on the dashboard's server and is never shown again; to change it, paste a new one.

### Step 12 · Notifications on your phone (optional)

1. **Edit → Page settings → Phone notifications → Set up…** and switch on **Send notifications to my phone**.
2. Install the **ntfy** app ([App Store](https://apps.apple.com/app/ntfy/id1625396347) · [Google Play](https://play.google.com/store/apps/details?id=io.heckel.ntfy)) and allow notifications.
3. In the app, tap **+** and paste the topic the dashboard shows (press **Copy**). Keep the server as `ntfy.sh`.
4. Press **Send test message**. Your phone should say *Hello from your homelab*.
5. Choose what you want to hear about and, if you like, quiet hours. **Save**.
6. A **🔔 Notifications** button now sits at the top of the page. Tap it and give each card and machine a green ✓ (sends) or a red ✕ (quiet). Only machines that start at boot are watched.

The topic is a long random name and works like a password: anyone who knows it can read your messages, so keep it to yourself. If you think someone knows it, use **Advanced → Make a new topic**. Running your own ntfy server? Enter its address under **Advanced**. Tapping a message opens the dashboard.

**One fault, one message.** When a container stops, you get one message that also names the cards that went down with it, not one for each. The same goes for the Proxmox host and a NAS. No alarms for what you start yourself: updates and restarts from the dashboard, a machine that is stopped while it is backed up, and the first 8 minutes after the host has started. If something is still down afterwards, you are told.

**🕘 History** at the top of the page (when you are logged in) lists what went down, came back or was updated during the last 30 days. It works without ntfy, and it also shows cards you have set to ✕. A dot means something new. Anything gone for less than 2 minutes is left out.

**⏸ Pause messages** in the Notifications window: 1 hour, 4 hours or until tomorrow at 08:00, while you work on something. Messages come back by themselves, and you are told if anything is still down. A power cut, a low UPS battery and wrong login codes always come through.

<br>

## 🔄 Keeping it up to date

### The dashboard itself

When a new release is published here, the dashboard shows **“New version available”**. Press it to update right away, or let it update itself **every night around 04:20** (if automatic updates are on).

What happens:

1. The release is downloaded from the repository chosen when you installed it (stored in a root-owned file, so the web page can never change it). The release tag must match the `VERSION` file.
2. The current version is backed up to a root-only folder.
3. The new files are installed and the service restarted.
4. A health check runs. **If it fails, the old version is put back automatically.**

Your data (`/var/lib/homelab-dashboard`: services, password, token, SSH key, backups) is never touched by updates.

### The guest scripts

Sometimes a release brings a better guest script. Machines with an older script then show **↻ Update script**.
Press it (or *Update scripts* to do all of them): each machine runs `selfupdate vX.Y.Z` and fetches the new `guest.sh` **from this GitHub repository** — see [How `selfupdate` is made safe](#everything-the-script-can-do-the-complete-list). No logging in to each machine.

<br>

## 🔐 Security model

| Area | How it is protected |
|---|---|
| **Proxmox host** | Nothing installed. Read-only API token (`PVEAuditor`, privilege separation). |
| **Proxmox certificate** | Fingerprint pinned at setup. On mismatch the token is never sent. |
| **Viewing** | Open on your LAN by default (read-only: status and numbers). Turn on **Page settings → Require login to view the page** and visitors only see a login box. |
| **Editing, updates, reboots** | Login required. Password hashed with PBKDF2. HttpOnly session cookie with `SameSite=Strict`, a required CSRF header on every change, and max 5 login attempts per minute. |
| **Two-factor login** | Optional, off by default. Standard 6-digit codes (TOTP); each code works once. 10 single-use backup codes, stored only as hashes. After 10 wrong codes in 15 minutes no codes are accepted, and you get a message on your phone if notifications are on. The QR code is drawn by the dashboard itself, so the secret is never sent to another website. |
| **Backup file** | Holds every key, so it is always locked: AES-256, keys made from your backup password with scrypt, and a check (HMAC) that refuses a wrong password or a changed file before anything is touched. Saving and restoring ask for the dashboard password again, and a code when 2FA is on. |
| **Reaching guests** | Only guests **you** set up. The key is locked to one script (`command=`), one source IP (`from=`) and no extras (`restrict`). |
| **What runs on guests** | 9 fixed commands. No shell, no arbitrary commands, no file transfer. |
| **Code on guests** | Script updates come only from GitHub at an exact release tag, never from the dashboard. |
| **Package safety** | `upgrade` only: never removes packages, keeps your config files, respects holds, never reboots by itself. |
| **Backups** | Read-only: the dashboard reads Proxmox's backup task logs with the same read-only token. It cannot start, change or delete a backup. |
| **Proxmox Backup Server** | Read-only API token (role `Audit`); only GET is ever sent. The certificate is pinned when you set up the card, and on a mismatch the secret is not sent. The secret is kept in `config.json` (readable only by the dashboard user) and never sent to a browser. |
| **Synology** | SNMP GET/GETNEXT only (reading). The dashboard cannot change anything on the NAS. |
| **UPS** | SNMP GET only (read-only community). There is no SET in the code, so the dashboard cannot change or switch off the UPS. |
| **Pi-hole** | Reads the summary with a Pi-hole *app password*. App sessions cannot change Pi-hole's settings, and the dashboard only calls read endpoints. The app password is kept in `config.json` (readable only by the dashboard user), never in `services.json`, and is never sent to the browser. |
| **Wake-on-LAN** | Only for the logged-in owner. It sends one standard wake-up packet on your own network and nothing else; it cannot turn anything off. MAC addresses are read from the container's own neighbour table (`/proc/net/arp`) and kept in `macs.json`. |
| **Phone notifications** | Off by default. The dashboard only *sends* to ntfy and never receives anything from it. Messages hold names and states only ("Plex is down"), never passwords, IPs of your guests or keys. The topic is a 32-character random name kept in `config.json`, shown only to you when logged in. |
| **The dashboard service** | Runs as its own system user `dashboard` without a login shell. |
| **Self-update** | Runs as root, so it trusts nothing the web process can write: the GitHub repository comes from a root-owned file (`/etc/homelab-dashboard/update-repo`), code backups live in a root-only folder, and no symlinks are followed. The release tag must match `VERSION`. |
| **Releases** | Not signed: whoever controls the GitHub account controls what gets installed. Protect it with **two-factor authentication**, or turn off automatic updates and update by hand. |
| **Network** | Plain HTTP by default. Turn on **HTTPS** in Page settings and everything is encrypted. The dashboard's own certificate authority is *name-constrained*: it can only vouch for private IP addresses and the dashboard's own names, so even a stolen key could never impersonate another website. |

> [!CAUTION]
> **Worst case, honestly:** if someone took over the dashboard container, they could *read* status from Proxmox, and *run apt upgrade or reboot* on the guests you set up. They could **not** get a shell on a guest, install their own code, change Proxmox, or touch the host.
>
> **Don’t open the dashboard to the internet**, not even with two-factor login: it can update and restart your machines. Use it on your LAN or through a VPN (WireGuard, Tailscale …). Then nobody outside can even see the login page. If you do it anyway, use HTTPS, **Require login to view the page** and two-factor login, all three.

<br>

## ❓ FAQ

<details>
<summary><b>Why not just run it on the Proxmox host?</b></summary>
<br>
Because the host should stay clean. Everything here runs in a 512 MB container that you can delete in two seconds, and the host only sees a read-only API token.
</details>

<details>
<summary><b>Does it need Docker, Node, pip or a database?</b></summary>
<br>
No. Python 3 standard library, one HTML file, systemd. Setup installs only <code>python3</code>, <code>openssh-client</code> and <code>ca-certificates</code> if they are missing.
</details>

<details>
<summary><b>Can it update the Proxmox host itself?</b></summary>
<br>
No, on purpose. That would mean giving the dashboard root on your hypervisor. Update the host from the Proxmox UI (<i>Node → Updates</i>).
</details>

<details>
<summary><b>Does it work with Alpine, Arch, Windows…?</b></summary>
<br>
Status and Proxmox data: yes, for every container and VM. One-click updates: only Debian/Ubuntu-based guests (anything with <code>apt</code>), for example Debian, Ubuntu Server and Desktop, Proxmox Backup Server and Pi-hole. Home Assistant OS, Alpine, Arch and Windows show up with status, but can’t be updated from the dashboard.
</details>

<details>
<summary><b>How often does it check for updates?</b></summary>
<br>
Every hour, after every update run, and when you press <i>Check for updates now</i> in the update window. A check only refreshes package lists and simulates; it installs nothing. In between, every 10 minutes, machines that have updates waiting get a quick recount without downloading anything, so an update you did by hand over SSH disappears from the dashboard within minutes.
</details>

<details>
<summary><b>What happens if a machine is off during an update?</b></summary>
<br>
Stopped machines are skipped, and a machine that can’t be reached fails with “could not connect (SSH)”. Either way, the others continue, and the summary tells you what happened.
</details>

<details>
<summary><b>How do I turn on two-factor login (2FA)?</b></summary>
<br>

Log in → **Edit → Page settings → Two-factor login → Set up…**

1. Type your dashboard password.
2. Scan the QR code with an authenticator app: Apple Passwords, Google Authenticator, 1Password, Bitwarden …
3. Type the 6 digits the app shows. Nothing is switched on before that code is right.
4. **Save the 10 backup codes** somewhere other than the phone. Each works once.

From now on you log in with password and code. **Remember this device for 30 days** is on: on that device the password is enough, also after you log out. Switch it off on a computer that isn't yours; then you are logged out after 12 hours. Safari and the app on your home screen count as two devices. **Log out other devices** makes all the others forget it.

- **New phone:** turn it off in the same place and set it up again.
- **Lost the phone:** log in with a backup code.
- **Lost both:** in the dashboard container, run `bash /opt/homelab-dashboard/setup.sh` and choose **6**. This can't be done from the web page.
- **The code is always wrong:** the clocks differ. Check the time on the phone and on the Proxmox host.
</details>

<details>
<summary><b>How do I back up the dashboard, or move it to a new container?</b></summary>
<br>

**Save:** Log in → **Edit → Page settings → Backup of the dashboard → Save…** Choose a backup password (or press **Make one**), and you get one file. Keep the file outside your Proxmox host, for example on your NAS, and the password in your password app. **Without the password, nobody can open the file.**

**Restore:** Same place → **Restore…** Choose the file and type its password. You see what is in it before anything changes. Afterwards, log in with the password from the backup. **Undo the restore** is in the same window.

**New container:** install the dashboard as usual, log in, and restore. Give the container the **same IP address** as the old one: your machines only let the dashboard in from there.

- **In the file:** cards, settings, passwords and 2FA, the keys for Proxmox, PBS, Pi-hole and your machines, notifications, the HTTPS certificate and the uptime history.
- **Not in the file:** the theme (each device has its own) and the program itself.
</details>

<details>
<summary><b>How do I turn on HTTPS?</b></summary>
<br>

Log in → **Edit → Page settings → HTTPS → Set up…** and follow the four steps:

1. **Create the certificate.** Nothing changes for `http://` yet.
2. **Trust it on this device.** Download the certificate and follow the short guide for Mac, iPhone, Windows or Android. Do this once on every device you use.
3. **Test this device.** The page checks that your browser trusts the certificate.
4. **Turn on HTTPS.** Only possible after step 3 passed. From now on `http://` sends you on to `https://`.

Two things people trip over:
- **Mac:** import the certificate into the **login** keychain (Keychain Access → *File → Import Items…*), not *System Roots*, then set it to **Always Trust**.
- **iPhone:** installing the profile is not enough. Also switch it on under **Settings → General → About → Certificate Trust Settings**.

Afterwards, remove the dashboard from your iPhone home screen / Mac Dock and add it again from the new `https://` address. Machines you set up for updates keep using plain `http://` for their script, so nothing changes for them. The certificate renews itself; the stamp you trusted lasts 10 years.
</details>

<details>
<summary><b>I turned on HTTPS and a device shows a big warning</b></summary>
<br>

That device doesn't trust the certificate yet. Either do step 2 on it (Page settings → HTTPS → Download certificate), or turn HTTPS off: in the dashboard container's console run `bash /opt/homelab-dashboard/setup.sh` and choose **5) Turn off HTTPS**. Plain `http://` works again straight away.
</details>

<details>
<summary><b>How do I put the dashboard on my iPhone home screen?</b></summary>
<br>
Open the dashboard in <b>Safari</b> → press <b>Share</b> (the square with the arrow) → <b>Add to Home Screen</b> → <b>Add</b>. It gets its own icon and opens full screen without the browser bar. On Android (Chrome): menu ⋮ → <b>Add to Home screen</b>.
</details>

<details>
<summary><b>The host updates chip or the disks don't show up</b></summary>
<br>
They need the read-only token to be allowed to read the host's update list and disk list. Newer Proxmox versions allow this for the read-only <code>PVEAuditor</code> role; on older versions the dashboard simply leaves them out. Nothing else is affected, and the dashboard never asks for more rights.
</details>

<details>
<summary><b>Where do the backup chips come from? Can the dashboard start backups?</b></summary>
<br>
They come from Proxmox's own backup jobs (<i>Datacenter → Backup</i>): the dashboard reads the logs of the last 40 backup runs with the read-only token, so it works with Proxmox Backup Server and any other backup storage. With a <a href="#step-9--add-your-proxmox-backup-server-optional">Proxmox Backup Server card</a> it also asks the backup server itself, so older backups are found too. It cannot start backups — keep scheduling them in Proxmox. <b>Green</b> = backed up recently, <b>amber</b> = getting old, <b>red</b> = much older or failed, <b>grey</b> = no backup found. What counts as "recent" is your choice under <i>Page settings → A backup counts as fresh for</i>: 1 day (default), 2, 7 or 14 days — pick 7 days if you back up weekly.
<br><br>
<b>Tip:</b> if a container fails in <i>snapshot</i> mode (often because of NFS or other mounts inside the container), make a separate backup job for it with <b>Mode: Stop</b>.
</details>

<details>
<summary><b>Does the UPS card shut down my machines?</b></summary>
<br>
No. It only shows what the UPS reports. Shutting down is the job of NUT, PVE-UPS or your UPS vendor's software. Make sure only one of them is in charge, or that their timings are set deliberately.
</details>

<details>
<summary><b>My UPS is on USB, not on the network</b></summary>
<br>
The UPS card reads network cards over SNMP. A USB UPS is usually read by NUT; support for reading a NUT server may come later.
</details>

<details>
<summary><b>The Console button asks me to log in / shows 401</b></summary>
<br>
The console is Proxmox’s own web terminal, so it needs a Proxmox login in the same browser. A Proxmox login lasts about 2 hours when no Proxmox tab is open. The first time you press <b>Console</b> the dashboard explains this and offers a <b>Log in to Proxmox</b> button. Log in there, then open the console again. Keeping a Proxmox tab open avoids it.
</details>

<br>

## 🩺 Troubleshooting

| Symptom | Fix |
|---|---|
| **Test and save fails** | Is the guest reachable on TCP 22 from the dashboard? Different VLAN → see [Firewall](#step-6--firewall-only-if-you-use-vlans). Did you run the command on the *right* machine? |
| **“SSH does not allow root login”** | Set `PermitRootLogin prohibit-password` in `/etc/ssh/sshd_config`, then `systemctl restart ssh`. Key-only root login; passwords still blocked. |
| **Command not found / no curl** | Use `wget -qO- http://<dashboard-ip>/g \| sh`, or `apt install curl`. |
| **“Must be run as root”** | Use the command exactly as shown: `… \| sh` handles `sudo` by itself. |
| **Guest shows `unreachable`** | Machine off, IP changed, or firewall. Press ⚙ on the card to fix the IP. |
| **UPS card says “NO ANSWER”** | Is SNMP on at the network card, with v1/v2c and the right community? Is UDP 161 open from the dashboard? *Test connection* in the card dialog shows the error. |
| **VM shows “IP unknown”** | Install `qemu-guest-agent` (see [Step 3](#step-3--create-the-read-only-proxmox-api-token)) or type the IP in *Set up updates*. |
| **Proxmox section is empty / error** | Run `bash /opt/homelab-dashboard/setup.sh` → **4 Status**, then **2** to reconnect. Check the token’s permission on `/` with *Propagate*. |
| **Certificate changed** | You renewed the Proxmox certificate? Run setup → **2** again to pin the new fingerprint. |
| **No Plex row on the machine** | Press **↻ Update script** on that machine (it needs script v6), then wait half a minute. Plex must be installed from a `.deb`/apt package, not Docker. |
| **Plex stays locked** | Someone has a paused stream, or Plex does not answer on `127.0.0.1:32400` on its own machine. The Plex window shows which. |
| **Page looks old after an update** | Press **Ctrl+F5**. |

Logs: `journalctl -u homelab-dashboard -f` inside the dashboard container.

<br>

## 🔬 Under the hood

| File | Purpose |
|---|---|
| [`index.html`](index.html) | The whole UI. One file, no build step. |
| [`server.py`](server.py) | Web server, API, Proxmox client, SSH runner. Python stdlib only. |
| [`guest.sh`](guest.sh) | Prepares a guest for updates. Served by the dashboard at `/g`. |
| [`setup.sh`](setup.sh) | The menu: install, Proxmox connection, password, status. |
| [`self_update.py`](self_update.py) | Updates the dashboard from GitHub releases, with rollback. |
| [`services.json`](services.json) | Example service list for the first install. |
| `VERSION` | Current version. Must match the release tag. |

| Path in the container | Contents |
|---|---|
| `/opt/homelab-dashboard` | Program files (replaced by updates) |
| `/var/lib/homelab-dashboard` | Your data: `config.json`, `services.json`, password hash, token, SSH key, `ups_events.json` (power cut log), `backups/` (never touched by updates) |

<details>
<summary><b>Publishing a new version (for maintainers and forks)</b></summary>
<br>

1. Bump `VERSION` (e.g. `2.1.0`) and commit/upload the files.
2. Create a **release** with the tag `v2.1.0`. The tag must match `VERSION` exactly.
3. Every dashboard shows “New version available”, and updates itself at night if automatic updates are on.

**Running your own fork?** Enter your own `user/repo` as the GitHub repository in setup. The dashboard updates from your releases, and new guests fetch their script updates from your repository.
</details>

<br>

## 📜 License

[MIT](LICENSE) © MorphyDK

<div align="center">
<br>
<sub>Built for homelabbers who like nice things and clean hosts. ⭐ Star the repo if it made your homelab a little better.</sub>
</div>
