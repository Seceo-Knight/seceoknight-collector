# SeceoKnight Installation Guide

Step by step, from an empty VM to a working SeceoKnight installation.
Follow the part for the mode you are installing.

| Mode | Machines | Operating system | Part |
|---|---|---|---|
| All-in-one (standard) | 1: collector + SIEM UI | Ubuntu Server 24.04 | Part A |
| Separate (large clients) | 2: collector, SIEM UI | Amazon Linux 2023 + Ubuntu | Part B |

Status of this guide: Part A is being tested now. Part B follows after Part A.

---

## What you need before you start

- A GitHub token that can read these private repos:
  `Seceo-Knight/seceoknight-collector`, `Seceo-Knight/seceoknight-manager`, `Seceo-Knight/seceoknight-indexer`
  (GitHub > Settings > Developer settings > Fine-grained tokens, permission "Contents: Read")
- The SeceoKnight SIEM release for the client (protected release tarball) and its license file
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

- Storage: use the entire disk. On the summary screen edit `ubuntu-lv` and set it to the maximum size.
- Username: `skadmin` (never use `seceoknight`, that name is reserved for the SeceoKnight service)
- Server name: `sec-collector`
- Tick "Install OpenSSH server"
- No snaps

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

### A4. Download SeceoKnight

```
apt install -y gh git
read -s -p "Paste token and press Enter: " GH_TOKEN; export GH_TOKEN; echo
gh auth status 2>&1 | head -2
```

Expected: `Logged in to github.com account Seceo-Knight`

```
gh repo clone Seceo-Knight/seceoknight-collector /root/seceoknight-collector
mkdir -p /root/seceoknight-pkgs
gh release download v4.14.7-1 --repo Seceo-Knight/seceoknight-manager --pattern '*amd64*.deb' --dir /root/seceoknight-pkgs
gh release download v4.14.7-1 --repo Seceo-Knight/seceoknight-indexer --pattern '*amd64*.deb' --dir /root/seceoknight-pkgs
ls -lh /root/seceoknight-pkgs
```

Expected: two files, `seceoknight-manager_..._amd64_....deb` (about 630 MB)
and `seceoknight-indexer_..._amd64_....deb` (about 830 MB).

Remove the token from the machine:

```
unset GH_TOKEN
```

### A5. Copy the SIEM release to the machine

Copy the client's SIEM release tarball to the VM (for example with WinSCP) into `/root`, then:

```
mkdir -p /root/SeceoKnightSIEM
tar -xzf /root/seceoknight-protected-*.tar.gz -C /root/SeceoKnightSIEM --strip-components=1
ls /root/SeceoKnightSIEM/deploy.sh
```

(Not tested yet: the folder layout inside the tarball. Adjust `--strip-components` if `deploy.sh` is one level deeper.)

### A6. Run the all-in-one setup

Optional settings, put in front of the command:

- `RETENTION_DAYS=90` delete alerts older than 90 days (default 0 = keep everything)
- `NODE_NAME=sec-collector` host name
- `TIMEZONE=Asia/Kolkata`

```
cd /root/seceoknight-collector
PKG_DIR=/root/seceoknight-pkgs SIEM_DIR=/root/SeceoKnightSIEM bash allinone/setup-allinone-ubuntu.sh
```

Part 1 (collector) runs by itself, about 10 to 15 minutes. At the end it shows:

- `seceoknight-indexer active`, `seceoknight-manager active`, `filebeat active`
- the indexer cluster `seceoknight-cluster`, status `green` or `yellow`
- the API title `SeceoKnight API REST`
- the first `seceoknight-alerts-4.x-...` index

Part 2 (SIEM) then shows the answers to give and starts the SIEM installer. Answer:

| Question | Answer |
|---|---|
| Indexer server IP | `127.0.0.1` |
| Indexer port | `9200` |
| Indexer user / password | `admin` / `admin` (until changed in A8) |
| Manager API server IP | `127.0.0.1` |
| Manager API port | `55000` |
| Manager API user | `seceoknight` (type it, the default shown is old) |
| Manager API password | `seceoknight` (until changed in A8) |
| Everything else | as for this client |

### A7. Check

```
seceoknight status
```

Open `https://<VM IP>` in a browser and log in to the SIEM with the admin user created in A6.

### A8. Change the default passwords (every client)

(Steps follow after the test: indexer `admin`, manager API `seceoknight` and `seceoknight-ui`,
then the same passwords in the SIEM `backend/.env`.)

### A9. Lock down (every client)

(Steps follow: client user without admin rights, GRUB password, SSH key only,
disk encryption. See "Protection" below.)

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

## Protection

Planned for every client installation:

1. Clients get a normal user only, no `sudo`, no access to SeceoKnight folders
2. Root login disabled, SSH with your team's key only
3. GRUB boot password
4. Disk encryption sealed to the VM's virtual TPM
5. SIEM, SOAR and AI only run with a valid SeceoKnight license
6. Signed EULA with every client

---

## Default values

| What | Default | Change per client |
|---|---|---|
| Indexer user | `admin` / `admin` | yes |
| Manager API user | `seceoknight` / `seceoknight` | yes |
| Alert retention | none (all kept) | yes |
| Host name | `sec-collector` | optional |
| Ports open to the network (all-in-one) | 22, 80, 443, 1514, 1515 | no |
