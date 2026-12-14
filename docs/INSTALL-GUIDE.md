# SeceoKnight Installation Guide

Step by step, from an empty VM to a working SeceoKnight installation.
Follow the part for the mode you are installing.

| Mode | Machines | Operating system | Part |
|---|---|---|---|
| All-in-one (standard) | 1: collector + SIEM UI | Ubuntu Server 24.04 | Part A |
| Separate (large clients) | 2: collector, SIEM UI | Amazon Linux 2023 + Ubuntu | Part B |

Status of this guide: Part A was tested step by step on 2026-12-03 (Ubuntu 24.04, Hyper-V). Part B follows.

---

## What you need before you start

- A GitHub token that can read these private repos:
  `SeceoKnight/seceoknight-collector`, `SeceoKnight/seceoknight-manager`, `SeceoKnight/seceoknight-indexer`,
  `SeceoKnight/seceoknight-releases` (the SIEM packages)
  (on the SeceoKnight GitHub account: Settings > Developer settings > Fine-grained tokens,
  resource owner `SeceoKnight`, all repositories, permission "Contents: Read-only")
- The client's SeceoKnight SIEM license file (can also be added after installation)
- The client's details: IP address for the VM, retention period, admin e-mail, Ollama / AI engine address if used

---

## Part A: All-in-one on Ubuntu

### A1. Create the VM in Hyper-V

| Setting | Value |
|---|---|
| Generation | 2 |
| Memory | 16384 MB, Dynamic Memory OFF |
| Processors | 8 |
| Disk | 200 GB or more (depends on log volume and retention) |
| Network | a switch with internet access |
| Security | Secure Boot ON, template "Microsoft UEFI Certificate Authority" |
| ISO | Ubuntu Server 24.04 |

### A2. Install Ubuntu

Use the defaults, except:

- Storage: **tick "Encrypt the LVM group with LUKS"** and set a strong passphrase (keep it safe, your team only).
  This is the only way to stop a stolen disk being read on another machine, and it must be chosen here, it
  cannot be added later. Then use the entire disk: on the summary screen edit `ubuntu-lv` and set it to the maximum size.
- Username: `skadmin` (never use `seceoknight`, that name is reserved for the SeceoKnight service)
- Server name: `sec-collector`
- Tick "Install OpenSSH server"
- No snaps

On a Hyper-V Generation 2 VM, turn on the virtual TPM (VM Settings > Security > Enable Trusted Platform Module)
before installing, so the encrypted disk can be set to unlock automatically on this one machine (sealed to its
TPM) while staying unreadable on any other. Without a TPM, someone must type the passphrase at every boot.

After the reboot, log in as `skadmin` and become root:

```
sudo -i
```

### A3. Make sure the whole disk is used

```
lvextend -l +100%FREE /dev/ubuntu-vg/ubuntu-lv
resize2fs /dev/mapper/ubuntu--vg-ubuntu--lv
df -h / | tail -1
```

The size shown should be close to the disk size you chose in A1.
If `lvextend` says "New size matches existing size", the disk is already fully used. That is fine, carry on.

### A4. Download the collector and its packages

```
apt update
apt install -y gh git
read -s -p "Paste token and press Enter: " GH_TOKEN; export GH_TOKEN; echo
gh auth status 2>&1 | head -2
```

Expected: `Logged in to github.com account SeceoKnight`

```
gh repo clone SeceoKnight/seceoknight-collector /root/seceoknight-collector
mkdir -p /root/seceoknight-pkgs
gh release download v4.14.7-2 --repo SeceoKnight/seceoknight-manager --pattern '*amd64*.deb' --dir /root/seceoknight-pkgs
gh release download v4.14.7-1 --repo SeceoKnight/seceoknight-indexer --pattern '*amd64*.deb' --dir /root/seceoknight-pkgs
unset GH_TOKEN
ls -lh /root/seceoknight-pkgs
```

Expected: `seceoknight-manager_..._amd64_....deb` (about 630 MB)
and `seceoknight-indexer_..._amd64_....deb` (about 830 MB).

### A5. Download the SIEM package

Run this from `/tmp` (not inside the collector folder):

```
cd /tmp
read -rsp "GitHub download token: " SK_GH_TOKEN && echo && export SK_GH_TOKEN && \
curl -fsSL -H "Authorization: Bearer $SK_GH_TOKEN" -H "Accept: application/vnd.github.raw" \
  https://api.github.com/repos/SeceoKnight/seceoknight-releases/contents/get-seceoknight.sh -o get-seceoknight.sh && \
chmod +x get-seceoknight.sh && ./get-seceoknight.sh; unset SK_GH_TOKEN
```

Expected: `Fingerprint checked: OK` and `Saved: /tmp/seceoknight-protected-....tar.gz`.
Do NOT follow the "Next" lines it prints (they use `/opt/seceoknight`, which on a collector is the manager's folder).
The setup in A6 unpacks the SIEM into `/opt/seceoknight-siem` instead.

### A6. Run the all-in-one setup

Optional settings, put in front of the command:

- `RETENTION_DAYS=90` delete alerts older than 90 days (default 0 = keep everything)
- `NODE_NAME=sec-collector` host name
- `TIMEZONE=Asia/Kolkata`
- `SIEM_USER=skadmin` the user that runs the SIEM installer (default: the user you logged in with)

```
cd /root/seceoknight-collector
PKG_DIR=/root/seceoknight-pkgs SIEM_PKG=$(ls /tmp/seceoknight-protected-*.tar.gz | tail -1) \
  bash allinone/setup-allinone-ubuntu.sh 2>&1 | tee /root/setup-allinone.log
```

Keep the SSH window open until it finishes.

**Part 1 (collector)** runs by itself, about 10 to 15 minutes. At "Checking everything" it shows:

- `seceoknight-indexer active`, `seceoknight-manager active`, `filebeat active`
- indexer `seceoknight-cluster`, status `green`
- API title `SeceoKnight API REST`
- an index `seceoknight-alerts-4.x-<date>` with a few hundred alerts (the collector watching itself)

If Part 1 stops with an ERROR, fix the cause and run the same command again: it reuses the
certificates and skips what is already done.
If Part 2 (the SIEM installer) stops, run the same command again. Part 1 is safe to repeat, and when the
SIEM installer asks about "settings from another installation", answer `2` to keep what was already entered.

**Part 2 (SIEM)** unpacks the SIEM into `/opt/seceoknight-siem`, shows the answers below, waits for Enter,
then runs the SIEM `deploy.sh` as the admin user:

| Question | Answer |
|---|---|
| Indexer server IP | `127.0.0.1` |
| Indexer port | `9200` |
| Indexer user / password | `admin` / `admin` (until changed in A8) |
| Manager API server IP | `127.0.0.1` |
| Manager API port | `55000` |
| Manager API user | `seceoknight` (the default; older SIEM packages show another name, then type it) |
| Manager API password | `seceoknight` (type it, do NOT press Enter: Enter would use the indexer password) |
| License file | Enter, add it later |
| "Settings from another installation" | `1` on a new machine (only asked if old settings are found) |
| Everything else | as for this client |

Afterwards the script writes the SeceoKnight index names into `/opt/seceoknight-siem/backend/.env`
and restarts the SIEM.

### A7. Check

```
seceoknight status
sudo systemctl status seceoknight --no-pager | head -3
```

Open `https://<VM IP>` in a browser and log in with the admin user created in A6.
The dashboard shows the collector's own alerts straight away.

If the SIEM shows no alerts, check these lines in `/opt/seceoknight-siem/backend/.env`,
then `sudo systemctl restart seceoknight`:

```
SECEOKNIGHT_INDEX=seceoknight-alerts-*
SECEOKNIGHT_VULN_INDEX=seceoknight-states-vulnerabilities-*
SECEOKNIGHT_INVENTORY_PREFIX=seceoknight-states-inventory-
```

### A7b. Install the client license

Send the Server ID shown at the end of the SIEM installer to SeceoKnight, then, as the admin user
(not root: type `exit` first if you are in `sudo -i`):

```
cd /opt/seceoknight-siem
./seceoknight-license.sh install /tmp/<client>-<date>.key
./seceoknight-license.sh status
```

### A7c. SeceoKnight AI (optional, if the client has the AI add-on)

The AI runs on its own Ubuntu server. Full steps: README of `SeceoKnight/seceoknight-ai`. In short:

1. AI server (as root), with the IP of this all-in-one machine:
   ```
   git clone https://github.com/SeceoKnight/seceoknight-ai.git ~/SeceoKnight_Intelligence
   ALLOW_FROM=<all-in-one IP> bash ~/SeceoKnight_Intelligence/machine2-ai-engine/install.sh
   ```
   At the end it prints the API key and the lines for the SIEM.
2. This all-in-one machine (as root), with the IP of the AI server and the API key:
   ```
   git clone https://github.com/SeceoKnight/seceoknight-ai.git ~/SeceoKnight_Intelligence
   bash ~/SeceoKnight_Intelligence/machine1-wazuh/install-watcher.sh <AI server IP> <API key>
   ```
3. In `/opt/seceoknight-siem/backend/.env` set `AI_ENGINE_URL`, `AI_ENGINE_TOKEN` and `OLLAMA_URL`
   (as printed in 1), then `sudo systemctl restart seceoknight`.

Check: the SIEM tab **SeceoKnight AI** shows "AI engine online".

### A7d. Malware removal by file hash (optional)

Detects known malware on Windows endpoints by MD5 hash and deletes it.

Get the abuse.ch key (free, once; optional): go to https://auth.abuse.ch, sign up with an email address,
confirm the email and log in, then on your account page create or reveal the **Auth-Key** and copy it.
Without a key, only your own hashes are used.

On this machine, as root:

```
bash /root/seceoknight-collector/addons/malware-response/install-malware-response.sh YOUR-ABUSECH-KEY
```

The Windows part (`remove-threat.exe` on each endpoint) and a safe test: `addons/malware-response/README.md`.

### A7e. Threat intelligence: AbuseIPDB, brute force, DLP (optional)

Alerts on malicious IPs (FortiGate, Sysmon, Office 365), FortiGate brute force, sensitive files and USB
devices, and gives the FortiGate a block list.

Get the AbuseIPDB key (free, once): go to https://www.abuseipdb.com, log in (or sign up), click your
account name at the top right, then **API**, then **Create Key**, and copy the key.

On this machine, as root (`--fortigate` is optional):

```
bash /root/seceoknight-collector/addons/threat-intel/install-threat-intel.sh --key YOUR-ABUSEIPDB-KEY --fortigate FORTIGATE_IP
```

Then add this in your firewall (FortiGate External Connector): `http://COLLECTOR_IP:8080/blocked_ips.txt`

FortiGate steps and the Windows agent settings for DLP and USB: `addons/threat-intel/README.md`.

### A7f. Base tuning (every client, automatic)

The setup script in A6 already ran it at the end; check its output has
`Manager running with the SeceoKnight base tuning`. It installs:

- the SOAR ransomware rule (100650), the noise rule (100830), the svchost false-positive rule (100961)
- the Sysmon rule **255000** (PowerShell started), level 12
- the rule levels from `addons/base-tuning/levels.conf` (81606, 81626, 5712, 5763 at 12)
- for **every Windows agent at once** (shared `agent.conf`): send the **Sysmon** and **Defender** logs.
  Nothing to add to `ossec.conf` on each PC; the agents pick it up within about 10 minutes.
- the agent version patch, if the manager needs it

Sysmon itself must still be installed on each Windows computer (the SOAR repo's PLAYBOOKS.md, item W3).

Run it again by hand after a manager upgrade, or after adding a rule to `levels.conf`:

```
bash /root/seceoknight-collector/addons/base-tuning/install-base-tuning.sh
```

To give **any other default rule** a new level, never edit the ruleset files: add `<rule id> <level>`
to `addons/base-tuning/levels.conf` (every client) or to `/opt/seceoknight/etc/seceoknight-levels.conf`
(this client only) and run it again. Details: `addons/base-tuning/README.md`.

### A7g. Firewall, router and switch logs (every client with network devices)

Network devices send their logs as syslog (UDP 514). One command allows them, whatever their
IPs: it adds them to the manager's syslog setting **and** opens UDP 514 in this machine's firewall
for those devices only. Never edit `ossec.conf` by hand for this.

1. On each device, set syslog to this machine's IP, UDP 514 (FortiGate: **Log & Report > Log
   Settings > Send logs to syslog**, or `config log syslogd setting`).
2. Find which devices are sending (listens 30 seconds):

   ```
   bash /root/seceoknight-collector/tools/add-syslog-device.sh --detect
   ```

   It lists each device's IP and prints the exact command to allow them all.
3. Allow them (any number of IPs, or a range like `10.0.0.0/24`):

   ```
   bash /root/seceoknight-collector/tools/add-syslog-device.sh 192.168.1.1 192.168.1.2
   ```

   ✅ `Manager setting: ... may send syslog`, `Firewall (ufw): UDP 514 open for ... only`,
   `Manager restarted and listening on UDP 514`.
4. A new device later: run step 3 again with its IP. `--list` shows who is allowed now.

Normal "allowed traffic" lines do not become alerts; denied traffic, logins, VPN, attacks and
known-bad IPs do. Check: `grep -c '"fortigate' /opt/seceoknight/logs/alerts/alerts.json`.

### A7h. Edge Defence rules (optional, if the client has Edge Defence)

Edge Defence runs on the AI machine (see the Edge Defence repo `seceoknight-edge`). Its events come to this
collector through the SeceoKnight agent on that machine. Add the rules for them here, as root:

```
bash /root/seceoknight-collector/addons/edge-defence/install-edge-defence-rules.sh
```

### A7i. URLhaus malware sites (optional)

Alerts when a Windows computer looks up a malware domain (rule 100702) or connects to a malware IP
(rule 100703) from the URLhaus list. These two rules start SOAR playbook 22. The list is refreshed
every 6 hours; shared platforms such as GitHub, Google Drive, OneDrive and Dropbox are never listed,
so normal use of them never raises an alert.

Get the abuse.ch Auth-Key (free, once): go to https://auth.abuse.ch, log in, open **Optional**,
then under **API Keys** click **Generate Key**, and copy it.

On this machine, as root (it asks for the key, hidden):

```
bash /root/seceoknight-collector/addons/urlhaus/install-urlhaus.sh
```

Check the output ends with `Manager running with the URLhaus rules` and shows the number of malware
domains. Add the client's own domains to the safe list and the test: `addons/urlhaus/README.md`.

### A7j. Company email addresses in data breaches (optional)

Checks every company domain once a day against XposedOrNot (free) and, for paying clients, Have I Been
Pwned, and alerts for every address with a new breach (rules 100601-100607). These rules start SOAR
playbook 6. First do the client onboarding in `addons/breach-monitor/README.md` section 1: a
security@ or admin@ mailbox on each domain, verification on https://xposedornot.com/domain-monitoring
(free, API key per domain) and, for paying clients, Have I Been Pwned (subscription, domain verified,
one API key). Then, on this machine, as root:

```
bash /root/seceoknight-collector/addons/breach-monitor/install-breach-monitor.sh
seceoknight-breach-monitor add-domain <client-domain>
seceoknight-breach-monitor run
```

Check `seceoknight-breach-monitor status` shows the domain with `last OK`. Test without a real breach:
`seceoknight-breach-monitor test-alert` (rule 100607). Details: `addons/breach-monitor/README.md`.

### A8. Change the default passwords (every client)

(Steps follow after the test: indexer `admin`, manager API `seceoknight` and `seceoknight-ui`,
then the same passwords in the SIEM `backend/.env`.)

### A9. Lock down (every client)

Harden the machine so the client can use the SIEM in a browser but cannot reach the Linux system to copy the
code, reset the admin password, or add an admin. As root:

```
bash /root/seceoknight-collector/tools/lockdown.sh
```

It asks before each change (GRUB boot password, lock root, keep only `skadmin` as admin, SSH brute-force
protection, and SSH key-only once your key is installed) and backs up every file it changes.
**Test it on a VM snapshot first**, because a wrong GRUB password can stop a machine booting.

Disk encryption is not done here: it is chosen when Ubuntu is installed (step A2).

What the client gets vs what your team keeps:

| Given to the client | Kept by your team only |
|---|---|
| The SIEM website login (Administrator user and password, in the SIEM UI) | The `skadmin` Linux account and its SSH key |
| | The GRUB boot password |
| | The disk encryption passphrase |

The client never gets a Linux login. For anything at the system level, your team logs in over SSH.

**If a client insists on a Linux login**, give them a limited one instead of your admin account. As root:

```
bash /root/seceoknight-collector/tools/add-client-user.sh client
```

It makes a normal user with no admin rights that cannot read the SeceoKnight code or data folders, and prints
the username and password to hand over. On the AI machine use `bash /root/seceoknight-edge/scripts/add-client-user.sh`.

### A10. Remove the install files (last step, every client)

When everything above is done and checked, delete what was downloaded for the install: the manager and
indexer packages, the SIEM package and the copy of this repo. The installed SeceoKnight software keeps running.
As root:

```
bash /root/seceoknight-collector/tools/cleanup-after-install.sh
```

It lists what it will delete and asks first (type `yes`). Do the same on the AI machine
(`bash /root/seceoknight-edge/scripts/cleanup-after-install.sh`).
Later, for an add-on or an update, download the repo again as in step A4 (`gh repo clone ...`).

---

## Part B: Separate machines (collector on Amazon Linux)

(Follows after Part A is tested.)

---

## Building a VHDX to hand to clients

1. Do Part A (or B) on a fresh VM, without client-specific settings
2. Run the cleanup, which also shuts the VM down:
   ```
   bash /root/seceoknight-collector/tools/cleanup-before-export.sh
   ```
3. Copy the `.vhdx` file of the VM after it is off

---

## Protection (why and how)

After deployment the machine sits on the client's own hardware, so the goal is: the client can use SeceoKnight
in a browser, but no one can reach the Linux system to **copy our code**, **reset the admin password**,
**add their own admin**, or **read the disk on another machine**. Here is each protection, what it stops, and how.

### The three passwords your team keeps (never give to the client)

| Password | What it is | Why | Set when |
|---|---|---|---|
| **`skadmin` password** | the normal Linux login and `sudo` password | your team's way into the machine and to root (`sudo -i`) | you type it during Ubuntu install (A2) |
| **GRUB boot password** | a separate password for the boot menu | stops someone editing boot options or entering recovery mode to get a root shell without the login password | the lockdown script asks for it (A9). Use a **different** password from `skadmin` |
| **Disk encryption passphrase** | unlocks the encrypted disk | a stolen or copied disk is unreadable on any other machine | you set it during Ubuntu install (A2) |

These three are different passwords on purpose: if one leaks, the others still protect the machine.

### What stops what

| Risk | What stops it | How |
|---|---|---|
| Client copies our code or data | No Linux login for the client, and the code folders are closed to everyone but the service account | A9: the client gets only the SIEM website login; if they insist on a Linux login, `add-client-user.sh` makes one with no access to `/opt/seceoknight*` |
| Someone resets the admin password or gets a root shell offline | GRUB boot password + disk encryption | A9 sets the GRUB password; A2 encrypts the disk, so booting into recovery or editing boot options is blocked and the disk can't be read offline to reset the password |
| Someone creates a new admin | Root account locked, only `skadmin` has `sudo`, and no recovery access (above) | A9 locks root and strips `sudo` from everyone except `skadmin` |
| Someone guesses the password over the network | SSH key only + brute-force lockout | A9: once your team's SSH key is installed, password login over SSH is turned off, and 5 wrong tries block the source for an hour |
| Stolen disk read on another computer | Disk encryption sealed to the VM's virtual TPM | A2: the disk unlocks only on this one machine (its TPM), and is unreadable anywhere else |
| Client runs SeceoKnight without paying, or copies the product | Machine-bound license + signed EULA | SIEM, SOAR and AI only run with a valid SeceoKnight license made for this machine's Server ID; every client signs the EULA |

### Your team's own access (from anywhere)

Your team keeps full remote root access. Log in over SSH as `skadmin` (with your team's key), then `sudo -i` for
root. Locking the root account does not stop this, it only blocks logging in *as* root directly. To reach the
machine from outside the client's office, use a VPN into their network, or a firewall rule that allows SSH only
from your team's IP.

### How to apply it (order)

1. **A2 (install time):** tick disk encryption and set its passphrase; create `skadmin` with a strong password.
2. **A9 (after everything works):** run `lockdown.sh` for the GRUB password, locking root, restricting `sudo`
   and brute-force protection. Turn on SSH key-only once your team's key is installed and tested.
3. **A10:** run `cleanup-after-install.sh` to delete the install files.

**Always take a VM snapshot before A9**, because a wrong GRUB password can stop a machine booting.

---

## Folders and ports on an all-in-one machine

| Part | Folder | Service | Ports |
|---|---|---|---|
| Manager | `/opt/seceoknight` | `seceoknight-manager` | 1514, 1515 (agents), 55000 (API, local only) |
| Indexer | `/etc/seceoknight-indexer`, `/usr/share/seceoknight-indexer`, `/var/lib/seceoknight-indexer` | `seceoknight-indexer` | 9200 (local only) |
| Log shipper | `/etc/filebeat` | `filebeat` (SeceoKnight Log Shipper) | none |
| SIEM console | `/opt/seceoknight-siem`, website in `/var/www/seceoknight` | `seceoknight`, `nginx` | 80, 443, backend 5001 (local only) |
| SIEM license | `/etc/seceoknight/license.key` | | |
| Certificates | `/root/seceoknight-certs` | | |

## Default values

| What | Default | Change per client |
|---|---|---|
| Indexer user | `admin` / `admin` | yes |
| Manager API user | `seceoknight` / `seceoknight` | yes |
| Alert retention | none (all kept) | yes |
| Host name | `sec-collector` | optional |
| Ports open to the network (all-in-one) | 22, 80, 443, 1514, 1515 (plus 514/udp and 8080 for the FortiGate only, with A7e) | no |

## Settings for all agents at once (shared agent.conf)

Anything every agent should do (read an extra log, watch a folder, run a command) is set **once on
the collector**, never in `ossec.conf` on each computer:

```
nano /opt/seceoknight/etc/shared/default/agent.conf
```

Every agent in the `default` group fetches it by itself within about 10 minutes and uses it together
with its own `ossec.conf` (on Windows it lands in `C:\Program Files (x86)\ossec-agent\shared\agent.conf`).
Put Windows-only settings inside `<agent_config os="Windows"> ... </agent_config>` (Linux: `os="Linux"`).

The base tuning (A7f) and the threat-intel add-on (A7e) already put the Sysmon and Defender logs and the
user folders (Desktop, Downloads, Documents) there; leave their marked blocks as they are.

After editing, check it, then wait for the agents (or restart one agent to get it at once):

```
/opt/seceoknight/bin/*verify-agent-conf* -f /opt/seceoknight/etc/shared/default/agent.conf
```

