#!/bin/bash
# =============================================================================
# SeceoKnight, MODE 2: all-in-one on one Ubuntu machine
#
# Part 1 (automatic): manager + indexer + log shipper, connected and branded
# Part 2 (SIEM UI):   unpacks the SeceoKnight SIEM package into /opt/seceoknight-siem and runs its
#                     deploy.sh as the admin user (not root), then sets the SeceoKnight index names
#
# Usage, as root (sudo -i):
#   PKG_DIR=/root/seceoknight-pkgs SIEM_PKG=/tmp/seceoknight-protected-XXXX.tar.gz \
#       bash allinone/setup-allinone-ubuntu.sh
#
# PKG_DIR   folder with seceoknight-manager_*.deb and seceoknight-indexer_*.deb
# SIEM_PKG  the SIEM package downloaded with get-seceoknight.sh (leave it out to install only Part 1)
# Optional: SIEM_DIR=/opt/seceoknight-siem   SIEM_USER=skadmin
#           NODE_NAME=sec-collector  TIMEZONE=Asia/Kolkata  RETENTION_DAYS=0
#           AGENT_REGISTRATION=open (default) | password | off
#
# Part 1 is safe to run again: it reuses certificates and skips what is already set up.
# =============================================================================
set -euo pipefail

OS_FAMILY=deb
INDEXER_RAM_SHARE=3          # indexer gets a third of the RAM, the rest is for manager + SIEM UI
SIEM_PKG="${SIEM_PKG:-}"
# The manager lives in /opt/seceoknight, so the SIEM gets its own folder
SIEM_DIR="${SIEM_DIR:-/opt/seceoknight-siem}"
# deploy.sh must run as a normal user with sudo, not as root
SIEM_USER="${SIEM_USER:-${SUDO_USER:-skadmin}}"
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

if [ -n "${SIEM_PKG}" ]; then
    [ -f "${SIEM_PKG}" ] || die "SIEM package not found: ${SIEM_PKG}"
    [ "${SIEM_DIR%/}" != "/opt/seceoknight" ] || die "SIEM_DIR must not be /opt/seceoknight (that is the manager's folder)"
    [ "${SIEM_USER}" != "root" ] || die "SIEM_USER must be a normal user with sudo, for example skadmin"
    id "${SIEM_USER}" >/dev/null 2>&1 || die "user ${SIEM_USER} does not exist"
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
log "Firewall: open 22, 80, 443, 1514 (and 1515 if agent registration is on); indexer and manager API only from this machine"
DEBIAN_FRONTEND=noninteractive apt-get install -y ufw >/dev/null
ufw --force reset >/dev/null
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw allow 22/tcp   >/dev/null   # SSH
ufw allow 80/tcp   >/dev/null   # SIEM web (redirects to HTTPS)
ufw allow 443/tcp  >/dev/null   # SIEM web
ufw allow 1514/tcp >/dev/null   # agents: events
[ "${AGENT_REGISTRATION}" != "off" ] && ufw allow 1515/tcp >/dev/null   # agents: self-registration
ufw --force enable >/dev/null
ufw status | sed -n '1,20p'

sk_verify "127.0.0.1"

# SeceoKnight base tuning on every client: SOAR and Sysmon rules, noise and false-positive rules,
# rule levels (addons/base-tuning/levels.conf), Windows agents send the Sysmon and Defender logs
bash "${SCRIPT_DIR}/../addons/base-tuning/install-base-tuning.sh" || warn "Base tuning did not finish: run addons/base-tuning/install-base-tuning.sh by hand"

# ---------------------------------------------------------------- Part 2
if [ -z "${SIEM_PKG}" ]; then
    log "Collector part is ready. SIEM UI not installed (SIEM_PKG was not given)."
    exit 0
fi

log "Unpacking the SeceoKnight SIEM into ${SIEM_DIR}"
mkdir -p "${SIEM_DIR}"
tar -xzf "${SIEM_PKG}" -C "${SIEM_DIR}"
chown -R "${SIEM_USER}:" "${SIEM_DIR}"
[ -f "${SIEM_DIR}/deploy.sh" ] || die "no deploy.sh in ${SIEM_PKG}"

log "Installing the SeceoKnight SIEM UI as ${SIEM_USER}"
cat << EOF

The SIEM installer will now ask its questions. For this all-in-one machine answer:

  Indexer (OpenSearch) server IP or name : 127.0.0.1
  Indexer port                           : 9200
  Indexer user name                      : admin
  Indexer password                       : ${IDX_ADMIN_PASS}
  Manager API server IP or name          : 127.0.0.1
  Manager API port                       : 55000
  Manager API user name                  : ${API_USER}      (older SIEM packages show another default, then type it)
  Manager API password                   : ${API_PASS}      (type it, do NOT press Enter)
  Everything else (admin user, Ollama, VirusTotal, office hours): as for this client.
  License file                           : Enter to add it later
  "Settings from another installation"   : 1 on a new machine, 2 if you are re-running this setup

It may ask for the password of ${SIEM_USER} (for sudo).
The SeceoKnight index names are written into backend/.env automatically afterwards.

Press Enter to start the SIEM installer...
EOF
read -r _
sudo -u "${SIEM_USER}" -H bash -c "cd '${SIEM_DIR}' && ./deploy.sh"

# deploy.sh writes the old default index names into backend/.env; set the SeceoKnight ones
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
    echo "SeceoKnight index names set in ${ENV_FILE}"
else
    warn "${ENV_FILE} not found: set the index names by hand (see docs/INSTALL-GUIDE.md)"
fi

log "SeceoKnight all-in-one is ready: open https://${NODE_IP}"
