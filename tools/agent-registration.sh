#!/bin/bash
# Change agent self-registration on an installed SeceoKnight collector. As root:
#
#   bash tools/agent-registration.sh open       agents register with only the collector IP (default)
#   bash tools/agent-registration.sh password   agents may register themselves with a password (printed)
#   bash tools/agent-registration.sh off        agents need a key from manage_agents
#   bash tools/agent-registration.sh status     show the current setting
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../common/lib.sh
. "${SCRIPT_DIR}/../common/lib.sh"
[ "$(id -u)" -eq 0 ] || die "Run it as root (sudo -i)"
[ -f "${MGR_HOME}/etc/ossec.conf" ] || die "No SeceoKnight manager in ${MGR_HOME}"

if [ "${1:-}" = "status" ]; then
    grep -A6 '<auth>' "${MGR_HOME}/etc/ossec.conf" | grep -E 'disabled|use_password' | sed 's/^ */  /'
    exit 0
fi
AGENT_REGISTRATION="${1:-}"
[ -n "${AGENT_REGISTRATION}" ] || die "Usage: bash $0 off|password|open|status"
sk_set_agent_registration
systemctl restart seceoknight-manager
if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
    if [ "${AGENT_REGISTRATION}" = "off" ]; then
        ufw delete allow 1515/tcp >/dev/null 2>&1 || true
        echo "Firewall: port 1515 closed"
    else
        ufw allow 1515/tcp >/dev/null
        echo "Firewall: port 1515 open"
    fi
fi
echo "Done. Existing agents keep working: they already have their key."
