# SeceoKnight Collector

Installs the complete SeceoKnight collector (manager, indexer, log shipper) with one script,
fully connected and branded. Used in our lab to build the SeceoKnight VHDX images that clients import in Hyper-V.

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
tools/            cleanup-before-export.sh (run last, before exporting a VHDX)
legacy/           old guide for the Wazuh-OVA based VHDX (existing clients only)
```

## Where the packages come from

- `seceoknight-manager` and `seceoknight-indexer`: built from the private repos
  Seceo-Knight/seceoknight-manager and Seceo-Knight/seceoknight-indexer, published as GitHub Releases.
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
