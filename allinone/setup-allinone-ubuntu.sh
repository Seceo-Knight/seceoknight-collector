#!/bin/bash
# =============================================================================
# SeceoKnight, MODE 2: all-in-one on one Ubuntu machine
#
# Part 1 (automatic): manager + indexer + log shipper, connected and branded
# Part 2 (SIEM UI):   runs the SeceoKnight SIEM deploy.sh from SIEM_DIR on this same machine
#
# Usage, as root:
#   PKG_DIR=/root/seceoknight-pkgs SIEM_DIR=/root/SeceoKnightSIEM bash allinone/setup-allinone-ubuntu.sh
#
# PKG_DIR must contain seceoknight-manager_*.deb and seceoknight-indexer_*.deb
# SIEM_DIR is the folder with the SIEM's deploy.sh (leave it empty to install only the collector part)
# Optional: NODE_NAME=sec-collector  TIMEZONE=Asia/Kolkata  RETENTION_DAYS=0
# =============================================================================
set -euo pipefail

OS_FAMILY=deb
INDEXER_RAM_SHARE=3          # indexer gets a third of the RAM, the rest is for manager + SIEM UI
SIEM_DIR="${SIEM_DIR:-}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../common/lib.sh
. "${SCRIPT_DIR}/../common/lib.sh"

# shellcheck disable=SC1091
. /etc/os-release
[ "${ID}" = "ubuntu" ] || die "Mode 2 (all-in-one) runs on Ubuntu"
case "${VERSION_ID}" in
    22.04|24.04) ;;
    *) warn "tested on Ubuntu 22.04 and 24.04, this is ${VERSION_ID}" ;;
esac

if [ -n "${SIEM_DIR}" ]; then
    [ -f "${SIEM_DIR}/deploy.sh" ] || die "no deploy.sh in SIEM_DIR=${SIEM_DIR}"
fi

# ---------------------------------------------------------------- Part 1
sk_check_system
[ "${MEM_MB}" -ge 15000 ] || warn "only ${MEM_MB} MB RAM, 16 GB or more is recommended for all-in-one"
sk_prepare_base
sk_create_certificates
sk_install_indexer
sk_install_manager
sk_install_logshipper
sk_apply_retention
sk_apply_branding "seceoknight nginx"

# Firewall: the indexer and manager API are only used by the SIEM on this machine
log "Firewall: open 22, 443, 1514, 1515; indexer and manager API only from this machine"
DEBIAN_FRONTEND=noninteractive apt-get install -y ufw >/dev/null
ufw --force reset >/dev/null
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw allow 22/tcp   >/dev/null   # SSH
ufw allow 80/tcp   >/dev/null   # SIEM web (redirects to HTTPS)
ufw allow 443/tcp  >/dev/null   # SIEM web
ufw allow 1514/tcp >/dev/null   # agents: events
ufw allow 1515/tcp >/dev/null   # agents: enrollment
ufw --force enable >/dev/null
ufw status | sed -n '1,20p'

sk_verify "127.0.0.1"

# ---------------------------------------------------------------- Part 2
if [ -z "${SIEM_DIR}" ]; then
    log "Collector part is ready. SIEM UI not installed (SIEM_DIR was not given)."
    exit 0
fi

log "Installing the SeceoKnight SIEM UI on this machine"
cat << EOF

The SIEM installer will now ask its questions. For this all-in-one machine answer:

  Indexer (OpenSearch) server IP or name : 127.0.0.1
  Indexer port                           : 9200
  Indexer user name                      : admin
  Indexer password                       : ${IDX_ADMIN_PASS}
  Manager API server IP or name          : 127.0.0.1
  Manager API port                       : 55000
  Manager API user name                  : ${API_USER}      (type it, the default shown is the old name)
  Manager API password                   : ${API_PASS}
  Index names                            : seceoknight-alerts-*, seceoknight-states-vulnerabilities-*,
                                           seceoknight-states-inventory-
  Everything else (admin user, license, Ollama, VirusTotal, office hours): as for this client.

Press Enter to start the SIEM installer...
EOF
read -r _
cd "${SIEM_DIR}"
bash ./deploy.sh

# deploy.sh writes backend/.env; make sure the SeceoKnight index names are in it
ENV_FILE="${SIEM_DIR}/backend/.env"
if [ -f "${ENV_FILE}" ]; then
    set_env() {
        if grep -q "^$1=" "${ENV_FILE}"; then
            sed -i "s#^$1=.*#$1=$2#" "${ENV_FILE}"
        else
            echo "$1=$2" >> "${ENV_FILE}"
        fi
    }
    set_env SECEOKNIGHT_INDEX "seceoknight-alerts-*"
    set_env SECEOKNIGHT_VULN_INDEX "seceoknight-states-vulnerabilities-*"
    set_env SECEOKNIGHT_INVENTORY_PREFIX "seceoknight-states-inventory-"
    systemctl restart seceoknight 2>/dev/null || true
    echo "Index names set in ${ENV_FILE}"
fi

log "SeceoKnight all-in-one is ready: open https://${NODE_IP}"
