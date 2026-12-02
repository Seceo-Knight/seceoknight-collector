#!/bin/bash
# =============================================================================
# SeceoKnight Collector, MODE 1: separate machines
#
# This machine (Amazon Linux 2023): manager + indexer + log shipper
# SIEM UI: on its own Ubuntu machine (run the SIEM deploy.sh there and give it this machine's IP)
#
# Usage, as root:
#   PKG_DIR=/root/seceoknight-pkgs bash separate/setup-collector-amazon.sh
#
# PKG_DIR must contain seceoknight-manager_*.rpm and seceoknight-indexer_*.rpm
# Optional: NODE_NAME=sec-collector  TIMEZONE=Asia/Kolkata  RETENTION_DAYS=0
# =============================================================================
set -euo pipefail

OS_FAMILY=rpm
INDEXER_RAM_SHARE=2          # indexer gets half the RAM (nothing else heavy runs here)
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../common/lib.sh
. "${SCRIPT_DIR}/../common/lib.sh"

grep -q 'ID="amzn"' /etc/os-release && grep -q 'VERSION_ID="2023"' /etc/os-release \
    || die "Mode 1 (separate) runs on Amazon Linux 2023"

sk_check_system
[ "${MEM_MB}" -ge 7000 ] || warn "only ${MEM_MB} MB RAM, 8 GB or more is recommended"
sk_prepare_base
sk_create_certificates
sk_install_indexer
sk_install_manager
sk_install_logshipper
sk_apply_retention
sk_apply_branding
sk_verify "${NODE_IP}"

log "SeceoKnight Collector is ready. Put the .env lines above into the SIEM on its Ubuntu machine."
