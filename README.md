# SeceoKnight Collector

Installs the complete SeceoKnight collector (manager, indexer, log shipper) with one script,
fully connected and branded. Used in our lab to build the SeceoKnight VHDX images that clients import in Hyper-V.

**Step-by-step installation guide: [docs/INSTALL-GUIDE.md](docs/INSTALL-GUIDE.md)**

The setup scripts also run the base tuning automatically (guide step **A7f**: SOAR and Sysmon rules,
noise rules, rule levels, every Windows agent sends Sysmon and Defender logs). Then, on every client, if the client has a firewall, router or switch,
their logs (step **A7g**, `tools/add-syslog-device.sh --detect`). To change the level of a default
rule, add a line to `addons/base-tuning/levels.conf`; never edit the default ruleset.

## Two deployment modes

| Mode | Machines | Script | Packages |
|---|---|---|---|
| 1. Separate | Collector on Amazon Linux 2023, SIEM UI on its own Ubuntu VM | `separate/setup-collector-amazon.sh` | `.rpm` |
| 2. All-in-one | Collector and SIEM UI on one Ubuntu VM | `allinone/setup-allinone-ubuntu.sh` | `.deb` |

All real work lives once in `common/lib.sh`, so both modes install exactly the same way.

## Folder layout

```
common/
  lib.sh          shared steps: certificates, indexer, manager, log shipper, branding, checks
  logshipper/     SeceoKnight Filebeat module, template and config
  branding/       SSH banner, login screen, boot image
separate/         Mode 1 script (Amazon Linux)
allinone/         Mode 2 script (Ubuntu)
addons/           base-tuning (EVERY client: SOAR rule, noise and false-positive rules,
                    rule levels from base-tuning/levels.conf), and optional add-ons:
                  malware-response (malware removal by file hash),
                  threat-intel (AbuseIPDB, FortiGate brute force, DLP and USB),
                  edge-defence (rules for the Edge Defence events)
                  urlhaus (malware site lookups and connections from Windows computers)
                  breach-monitor (company email addresses in data breaches and stealer logs)
tools/            add-syslog-device.sh (let firewalls, routers, switches send logs; any IPs)
                  fix-indexer-yellow.sh (indexer yellow / unassigned shards on one machine)
                  cleanup-before-export.sh (run last, before exporting a VHDX)
docs/             INSTALL-GUIDE.md, step by step from an empty VM
legacy/           old guide for the Wazuh-OVA based VHDX (existing clients only)
```

## Where the packages come from

- `seceoknight-manager` and `seceoknight-indexer`: built from the private repos
  SeceoKnight/seceoknight-manager and SeceoKnight/seceoknight-indexer, published as GitHub Releases.
  Copy them into `/root/seceoknight-pkgs` on the machine before running a setup script.
- Log shipper: the official Elastic filebeat-oss 7.10.2, downloaded by the script.
  Our SeceoKnight settings for it are in `common/logshipper`.

Packages are never committed to this repo (see `.gitignore`).

## Mode 1: separate machines

On the Amazon Linux 2023 VM, as root:

```
PKG_DIR=/root/seceoknight-pkgs bash separate/setup-collector-amazon.sh
```

At the end it prints the `.env` lines for the SIEM. Deploy the SIEM on its Ubuntu VM with its own `deploy.sh`.

## Mode 2: all-in-one (Ubuntu)

Collector and SeceoKnight SIEM UI on one Ubuntu 22.04 or 24.04 machine.
Recommended: 16 GB RAM, 8 vCPU, 200 GB disk. Full steps: [docs/INSTALL-GUIDE.md](docs/INSTALL-GUIDE.md).

On the Ubuntu VM, as root (`sudo -i` from the admin user, for example `skadmin`):

```
PKG_DIR=/root/seceoknight-pkgs SIEM_PKG=/tmp/seceoknight-protected-XXXX.tar.gz \
  bash allinone/setup-allinone-ubuntu.sh
```

- `PKG_DIR` contains `seceoknight-manager_*.deb` and `seceoknight-indexer_*.deb`
- `SIEM_PKG` is the SIEM package downloaded with `get-seceoknight.sh` (leave it out to install only the collector)

Part 1 installs the collector automatically and is safe to run again.
Part 2 unpacks the SIEM into `/opt/seceoknight-siem` (never `/opt/seceoknight`, that is the manager),
runs its `deploy.sh` as the admin user, then writes the SeceoKnight index names into its `backend/.env`.

The firewall only opens 22 (SSH), 80 and 443 (SIEM) and 1514, 1515 (agents).
The indexer (9200) and manager API (55000) are reachable only from inside the machine.

## Before exporting a VHDX

```
bash tools/cleanup-before-export.sh
```

The VM shuts down. Copy the VHDX after it is off.

## Defaults in the image (change per client)

| What | Default |
|---|---|
| Indexer user | admin / admin |
| Manager API user | seceoknight / seceoknight |
| Alert retention | none (all alerts kept) |
| Hostname | sec-collector |
