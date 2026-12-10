#!/bin/bash
# =============================================================================
# SeceoKnight Collector: shared building blocks
#
# Used by:
#   separate/setup-collector-amazon.sh   (Amazon Linux 2023, .rpm packages)
#   allinone/setup-allinone-ubuntu.sh    (Ubuntu, .deb packages)
#
# The calling script sets OS_FAMILY=rpm or OS_FAMILY=deb before sourcing this file.
# Every step lives here once, so a fix here fixes both modes.
# =============================================================================

COMMON_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

PKG_DIR="${PKG_DIR:-/root/seceoknight-pkgs}"
NODE_NAME="${NODE_NAME:-sec-collector}"
TIMEZONE="${TIMEZONE:-Asia/Kolkata}"
# Alert retention in days. 0 = keep everything (no policy). Set per client.
RETENTION_DAYS="${RETENTION_DAYS:-0}"
# Agent self-registration on port 1515: open (default: agents connect with only the collector IP),
# password (agents need the registration password) or off (agents need a key from manage_agents)
AGENT_REGISTRATION="${AGENT_REGISTRATION:-open}"
# Share of RAM for the indexer: 2 = half (collector only), 3 = a third (all-in-one)
INDEXER_RAM_SHARE="${INDEXER_RAM_SHARE:-2}"

CERT_DIR="/root/seceoknight-certs"
IDX_CONF="/etc/seceoknight-indexer"
IDX_HOME="/usr/share/seceoknight-indexer"
MGR_HOME="/opt/seceoknight"

# Default passwords in the image. Change them per client after deployment.
IDX_ADMIN_PASS="admin"
API_USER="seceoknight"
API_PASS="seceoknight"

FILEBEAT_RPM_URL="https://artifacts.elastic.co/downloads/beats/filebeat/filebeat-oss-7.10.2-x86_64.rpm"
FILEBEAT_DEB_URL="https://artifacts.elastic.co/downloads/beats/filebeat/filebeat-oss-7.10.2-amd64.deb"

log()  { echo -e "\n\033[1;32m=== $* ===\033[0m"; }
warn() { echo -e "\033[1;33mWARNING: $*\033[0m"; }
die()  { echo -e "\033[1;31mERROR: $*\033[0m" >&2; exit 1; }

# -----------------------------------------------------------------------------
# Package helpers (the only place that knows rpm vs deb)
# -----------------------------------------------------------------------------
sk_pkg_install() {
    if [ "${OS_FAMILY}" = "rpm" ]; then
        dnf install -y "$@"
    else
        DEBIAN_FRONTEND=noninteractive apt-get install -y "$@"
    fi
}

sk_find_package() {
    # sk_find_package <manager|indexer>  -> prints the package file path
    local ext="${OS_FAMILY}"
    ls "${PKG_DIR}"/seceoknight-"$1"_*."${ext}" 2>/dev/null | grep -v -e debuginfo -e '-min_' | sort -V | tail -1 || true
}

# -----------------------------------------------------------------------------
sk_check_system() {
    log "Checking the system"
    [ "$(id -u)" -eq 0 ] || die "run as root (sudo -i)"

    MGR_PKG="$(sk_find_package manager)"
    IDX_PKG="$(sk_find_package indexer)"
    [ -n "${MGR_PKG}" ] || die "no seceoknight-manager_*.${OS_FAMILY} in ${PKG_DIR}"
    [ -n "${IDX_PKG}" ] || die "no seceoknight-indexer_*.${OS_FAMILY} in ${PKG_DIR}"
    [ -d "${COMMON_DIR}/logshipper/seceoknight-module" ] || die "common/logshipper not found"
    [ -f "${COMMON_DIR}/branding/motd" ] || die "common/branding not found"

    MEM_MB=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
    NODE_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' | head -1)"
    [ -n "${NODE_IP}" ] || NODE_IP="127.0.0.1"

    echo "Manager package : ${MGR_PKG}"
    echo "Indexer package : ${IDX_PKG}"
    echo "Node name / IP  : ${NODE_NAME} / ${NODE_IP}"
    echo "Memory          : ${MEM_MB} MB"
}

# -----------------------------------------------------------------------------
sk_prepare_base() {
    log "Base packages, hostname and timezone"
    if [ "${OS_FAMILY}" = "rpm" ]; then
        dnf install -y openssl tar procps-ng
    else
        apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y openssl curl tar procps
    fi
    hostnamectl set-hostname "${NODE_NAME}"
    grep -q " ${NODE_NAME}\$" /etc/hosts || echo "127.0.1.1 ${NODE_NAME}" >> /etc/hosts
    timedatectl set-timezone "${TIMEZONE}" || true
}

# -----------------------------------------------------------------------------
sk_make_cert() {
    # sk_make_cert <name> <subject>
    local name="$1" subj="$2"
    openssl req -new -nodes -newkey rsa:2048 -keyout "${name}-key.pem" -out "${name}.csr" -subj "${subj}" 2>/dev/null
    printf "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:localhost,DNS:${NODE_NAME},IP:127.0.0.1,IP:${NODE_IP}\n" > "${name}.ext"
    openssl x509 -req -in "${name}.csr" -CA root-ca.pem -CAkey root-ca.key -CAcreateserial \
        -out "${name}.pem" -days 3650 -sha256 -extfile "${name}.ext" 2>/dev/null
    rm -f "${name}.csr" "${name}.ext"
}

sk_create_certificates() {
    if [ -f "${CERT_DIR}/root-ca.pem" ] && [ -f "${CERT_DIR}/indexer.pem" ] && [ -f "${CERT_DIR}/admin.pem" ] && [ -f "${CERT_DIR}/filebeat.pem" ]; then
        log "SeceoKnight certificates already exist, reusing them"
        ls "${CERT_DIR}"
        return 0
    fi
    log "Creating SeceoKnight certificates"
    rm -rf "${CERT_DIR}" && mkdir -p "${CERT_DIR}"
    (
        cd "${CERT_DIR}" || exit 1
        openssl req -x509 -new -nodes -newkey rsa:2048 -keyout root-ca.key -out root-ca.pem -days 3650 \
            -subj "/OU=SeceoKnight/O=SeceoKnight/L=California/" 2>/dev/null
        sk_make_cert indexer  "/C=US/L=California/O=SeceoKnight/OU=SeceoKnight/CN=node-1"
        sk_make_cert admin    "/C=US/L=California/O=SeceoKnight/OU=SeceoKnight/CN=admin"
        sk_make_cert filebeat "/C=US/L=California/O=SeceoKnight/OU=SeceoKnight/CN=${NODE_NAME}"
        chmod 600 ./*
    )
    ls "${CERT_DIR}"
}

# -----------------------------------------------------------------------------
sk_install_indexer() {
    log "Installing seceoknight-indexer"
    sk_pkg_install "${IDX_PKG}"

    mkdir -p "${IDX_CONF}/certs"
    cp "${CERT_DIR}/indexer.pem"     "${IDX_CONF}/certs/indexer.pem"
    cp "${CERT_DIR}/indexer-key.pem" "${IDX_CONF}/certs/indexer-key.pem"
    cp "${CERT_DIR}/admin.pem"       "${IDX_CONF}/certs/admin.pem"
    cp "${CERT_DIR}/admin-key.pem"   "${IDX_CONF}/certs/admin-key.pem"
    cp "${CERT_DIR}/root-ca.pem"     "${IDX_CONF}/certs/root-ca.pem"
    chmod 500 "${IDX_CONF}/certs" && chmod 400 "${IDX_CONF}/certs/"*
    chown -R seceoknight-indexer:seceoknight-indexer "${IDX_CONF}/certs"

    # Java heap: a share of the RAM, between 1 and 31 GB
    local heap=$(( MEM_MB / INDEXER_RAM_SHARE / 1024 ))
    [ "${heap}" -lt 1 ] && heap=1
    [ "${heap}" -gt 31 ] && heap=31
    sed -i "s/^-Xms.*/-Xms${heap}g/; s/^-Xmx.*/-Xmx${heap}g/" "${IDX_CONF}/jvm.options"
    echo "Indexer memory: ${heap} GB"

    sysctl -w vm.max_map_count=262144 >/dev/null
    systemctl daemon-reload
    systemctl enable --now seceoknight-indexer

    echo -n "Waiting for the indexer to start"
    local code
    for _ in $(seq 1 60); do
        code=$(curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:9200 || true)
        [ "${code}" != "000" ] && break
        echo -n "."; sleep 5
    done
    echo

    if curl -sk -u "admin:${IDX_ADMIN_PASS}" https://127.0.0.1:9200 | grep -q '"cluster_name"'; then
        echo "Indexer security is already set up"
    elif [ -x "${IDX_HOME}/bin/indexer-security-init.sh" ]; then
        bash "${IDX_HOME}/bin/indexer-security-init.sh"
    else
        OPENSEARCH_CONF_DIR="${IDX_CONF}" JAVA_HOME="${IDX_HOME}/jdk" runuser seceoknight-indexer --shell=/bin/bash \
            --command="${IDX_HOME}/plugins/opensearch-security/tools/securityadmin.sh -cd ${IDX_CONF}/opensearch-security -cacert ${IDX_CONF}/certs/root-ca.pem -cert ${IDX_CONF}/certs/admin.pem -key ${IDX_CONF}/certs/admin-key.pem -h 127.0.0.1 -p 9200 -icl -nhnv"
    fi

    # The new users need a few seconds to become active after the security setup
    echo -n "Checking the admin login"
    local ok=no
    for _ in $(seq 1 24); do
        if curl -sk -u "admin:${IDX_ADMIN_PASS}" https://127.0.0.1:9200 | grep -q '"cluster_name"'; then
            ok=yes; break
        fi
        echo -n "."; sleep 5
    done
    echo
    [ "${ok}" = "yes" ] || die "indexer is not answering with the admin user"
    curl -sk -u "admin:${IDX_ADMIN_PASS}" https://127.0.0.1:9200 | grep -E '"cluster_name"|"number"' || true
    sk_single_node_replicas
}

# One indexer node: a replica copy can never be placed (it must be on another node), so every
# index with a replica stays "yellow" with unassigned shards. New indices get no replica
# (template for all names, lowest order), and existing ones are set to 0.
sk_single_node_replicas() {
    curl -sk -u "admin:${IDX_ADMIN_PASS}" -X PUT "https://127.0.0.1:9200/_template/seceoknight-single-node" \
        -H 'Content-Type: application/json' \
        -d '{"index_patterns":["*"],"order":-100,"settings":{"number_of_replicas":0}}' >/dev/null || true
    # the index management history index (.opendistro-ism-managed-index-history-*) is created
    # with its own replica setting that ignores the template, so set that to 0 as well
    curl -sk -u "admin:${IDX_ADMIN_PASS}" -X PUT "https://127.0.0.1:9200/_cluster/settings" \
        -H 'Content-Type: application/json' \
        -d '{"persistent":{"plugins.index_state_management.history.number_of_replicas":0}}' >/dev/null || true
    local idx
    for idx in $(curl -sk -u "admin:${IDX_ADMIN_PASS}" "https://127.0.0.1:9200/_cat/shards?h=index,prirep,state" \
                 | awk '$2=="r" && $3=="UNASSIGNED" {print $1}' | sort -u); do
        # system indices (.opendistro-*) only accept the admin certificate
        curl -sk -u "admin:${IDX_ADMIN_PASS}" -X PUT "https://127.0.0.1:9200/${idx}/_settings" \
            -H 'Content-Type: application/json' -d '{"index":{"number_of_replicas":0}}' | grep -q '"acknowledged":true' \
        || curl -sk --cert "${IDX_CONF}/certs/admin.pem" --key "${IDX_CONF}/certs/admin-key.pem" \
            -X PUT "https://127.0.0.1:9200/${idx}/_settings" \
            -H 'Content-Type: application/json' -d '{"index":{"number_of_replicas":0}}' >/dev/null || true
    done
}

# -----------------------------------------------------------------------------
sk_install_manager() {
    log "Installing seceoknight-manager"
    sk_pkg_install "${MGR_PKG}"

    # Connect the manager to the local indexer (vulnerability and inventory data)
    sed -i 's#<host>https://0.0.0.0:9200</host>#<host>https://127.0.0.1:9200</host>#' "${MGR_HOME}/etc/ossec.conf"
    echo "admin"             | "${MGR_HOME}/bin/seceoknight-keystore" -f indexer -k username
    echo "${IDX_ADMIN_PASS}" | "${MGR_HOME}/bin/seceoknight-keystore" -f indexer -k password

    sk_set_agent_registration

    systemctl daemon-reload
    systemctl enable seceoknight-manager
    systemctl restart seceoknight-manager
    sleep 10
    echo "Programs running: $("${MGR_HOME}/bin/seceoknight-control" status | grep -c "is running" || true)"
}

# Agent self-registration (port 1515), set by AGENT_REGISTRATION:
#   open      agents register themselves with only the collector IP (default)
#   password  agents may register themselves with the registration password (printed, in etc/authd.pass)
#   off       agents connect only with a key made on the collector with manage_agents
sk_set_agent_registration() {
    local conf="${MGR_HOME}/etc/ossec.conf" pass="${MGR_HOME}/etc/authd.pass" disabled use_password
    case "${AGENT_REGISTRATION}" in
        off)      disabled=yes; use_password=no ;;
        password) disabled=no;  use_password=yes ;;
        open)     disabled=no;  use_password=no ;;
        *) die "AGENT_REGISTRATION must be off, password or open (not '${AGENT_REGISTRATION}')" ;;
    esac
    python3 - "${conf}" "${disabled}" "${use_password}" <<'PYEOF'
import re, sys
p, disabled, use_password = sys.argv[1:]
s = open(p).read()
m = re.search(r"<auth>.*?</auth>", s, re.S)
if not m:
    sys.exit("no <auth> section in " + p)
block = re.sub(r"<disabled>\s*\w+\s*</disabled>", f"<disabled>{disabled}</disabled>", m.group(0), count=1)
block = re.sub(r"<use_password>\s*\w+\s*</use_password>", f"<use_password>{use_password}</use_password>", block, count=1)
open(p, "w").write(s[:m.start()] + block + s[m.end():])
PYEOF
    if [ "${AGENT_REGISTRATION}" = "password" ]; then
        if [ ! -s "${pass}" ]; then
            (umask 027; openssl rand -hex 12 > "${pass}")
        fi
        chown root:seceoknight "${pass}"; chmod 640 "${pass}"
        echo "Agent registration: with password. Password: $(cat "${pass}")  (also in ${pass})"
    elif [ "${AGENT_REGISTRATION}" = "off" ]; then
        echo "Agent registration: off. Agents need a key: ${MGR_HOME}/bin/manage_agents (A = add, E = extract key)"
    else
        echo "Agent registration: open (agents connect with the collector IP, or with a key from manage_agents)"
    fi
}

# -----------------------------------------------------------------------------
sk_install_logshipper() {
    log "Installing the SeceoKnight Log Shipper"
    if ! command -v filebeat >/dev/null 2>&1; then
        if [ "${OS_FAMILY}" = "rpm" ]; then
            dnf install -y "${FILEBEAT_RPM_URL}"
        else
            curl -sL -o /tmp/filebeat-oss.deb "${FILEBEAT_DEB_URL}"
            DEBIAN_FRONTEND=noninteractive apt-get install -y /tmp/filebeat-oss.deb
            rm -f /tmp/filebeat-oss.deb
        fi
    fi

    cp "${COMMON_DIR}/logshipper/filebeat.yml"              /etc/filebeat/filebeat.yml
    cp "${COMMON_DIR}/logshipper/seceoknight-template.json" /etc/filebeat/seceoknight-template.json
    chmod 644 /etc/filebeat/seceoknight-template.json
    rm -rf /usr/share/filebeat/module/seceoknight
    cp -r "${COMMON_DIR}/logshipper/seceoknight-module"     /usr/share/filebeat/module/seceoknight

    mkdir -p /etc/filebeat/certs
    cp "${CERT_DIR}/filebeat.pem" "${CERT_DIR}/filebeat-key.pem" "${CERT_DIR}/root-ca.pem" /etc/filebeat/certs/
    chmod 500 /etc/filebeat/certs && chmod 400 /etc/filebeat/certs/*

    filebeat keystore create --force >/dev/null
    echo "admin"             | filebeat keystore add username --stdin --force >/dev/null
    echo "${IDX_ADMIN_PASS}" | filebeat keystore add password --stdin --force >/dev/null

    # Brand the service: "SeceoKnight Log Shipper", also reachable as seceoknight-logshipper
    local unit
    unit="$(systemctl show -p FragmentPath filebeat | cut -d= -f2)"
    mkdir -p /etc/systemd/system/filebeat.service.d
    printf '[Unit]\nDescription=SeceoKnight Log Shipper\n' > /etc/systemd/system/filebeat.service.d/10-seceoknight.conf
    [ -n "${unit}" ] && ln -sf "${unit}" /etc/systemd/system/seceoknight-logshipper.service

    systemctl daemon-reload
    systemctl enable --now filebeat
    sleep 5
    filebeat test output | tail -4 || warn "log shipper cannot reach the indexer yet"
}

# -----------------------------------------------------------------------------
sk_apply_retention() {
    if ! [ "${RETENTION_DAYS}" -gt 0 ] 2>/dev/null; then
        log "Alert retention: not set (all alerts are kept, set it per client)"
        return 0
    fi
    log "Alert retention: ${RETENTION_DAYS} days"
    curl -sk -u "admin:${IDX_ADMIN_PASS}" -X PUT "https://127.0.0.1:9200/_plugins/_ism/policies/seceoknight-retention" \
        -H 'Content-Type: application/json' -d '{
      "policy": {
        "description": "Delete SeceoKnight alert indices older than '"${RETENTION_DAYS}"' days",
        "default_state": "hot",
        "states": [
          { "name": "hot", "actions": [], "transitions": [ { "state_name": "delete", "conditions": { "min_index_age": "'"${RETENTION_DAYS}"'d" } } ] },
          { "name": "delete", "actions": [ { "delete": {} } ] }
        ],
        "ism_template": [ { "index_patterns": ["seceoknight-alerts-4.x-*"], "priority": 100 } ]
      }
    }' | grep -q '"_id"' && echo "Retention policy created" || warn "retention policy not created (it may exist already)"
}

# -----------------------------------------------------------------------------
sk_apply_branding() {
    # sk_apply_branding "<extra services for the seceoknight command>"
    local extra_services="${1:-}"
    log "Applying SeceoKnight branding"

    # Console and SSH banners
    cp "${COMMON_DIR}/branding/motd"  /etc/motd
    cp "${COMMON_DIR}/branding/issue" /etc/issue
    sed -e "s#\\\\n#${NODE_NAME}#; s#\\\\4#${NODE_IP}#" "${COMMON_DIR}/branding/issue" > /etc/issue.net
    if grep -qE '^#?Banner ' /etc/ssh/sshd_config; then
        sed -i 's|^#\?Banner .*|Banner /etc/issue.net|' /etc/ssh/sshd_config
    else
        echo 'Banner /etc/issue.net' >> /etc/ssh/sshd_config
    fi
    systemctl restart sshd 2>/dev/null || systemctl restart ssh 2>/dev/null || true

    # Management commands
    cat > /usr/local/bin/seceoknight << EOL
#!/bin/bash
echo "=== SeceoKnight ==="
case "\$1" in
  start|stop|restart|status|enable|disable)
    systemctl "\$1" seceoknight-indexer seceoknight-manager filebeat ${extra_services} --no-pager
    ;;
  *)
    echo "Usage: seceoknight {start|stop|restart|status|enable|disable}"
    ;;
esac
EOL
    cat > /usr/local/bin/seceoknight-agents << 'EOL'
#!/bin/bash
echo "=== SeceoKnight Agent Management ==="
/opt/seceoknight/bin/manage_agents "$@"
EOL
    chmod 755 /usr/local/bin/seceoknight /usr/local/bin/seceoknight-agents

    # Boot screen
    local grub_dir grub_cfg_cmd
    if [ "${OS_FAMILY}" = "rpm" ]; then
        grub_dir=/boot/grub2; grub_cfg_cmd="grub2-mkconfig -o /boot/grub2/grub.cfg"
    else
        grub_dir=/boot/grub;  grub_cfg_cmd="update-grub"
    fi
    if [ -f /etc/default/grub ] && [ -d "${grub_dir}" ]; then
        cp "${COMMON_DIR}/branding/seceoknight.png" "${grub_dir}/seceoknight.png"
        sed -i '/^GRUB_TIMEOUT=/d; /^GRUB_TIMEOUT_STYLE=/d; /^GRUB_TERMINAL_OUTPUT=/d; /^GRUB_GFXMODE=/d; /^GRUB_BACKGROUND=/d' /etc/default/grub
        sed -i 's/^GRUB_TERMINAL=/#GRUB_TERMINAL=/' /etc/default/grub
        {
            echo 'GRUB_TIMEOUT=5'
            echo 'GRUB_TIMEOUT_STYLE=menu'
            echo 'GRUB_TERMINAL_OUTPUT="gfxterm"'
            echo 'GRUB_GFXMODE=1024x768'
            echo "GRUB_BACKGROUND=\"${grub_dir}/seceoknight.png\""
        } >> /etc/default/grub
        for f in /boot/loader/entries/*.conf; do
            [ -f "$f" ] && sed -i 's/^title .*/title SeceoKnight/' "$f"
        done
        ${grub_cfg_cmd} >/dev/null 2>&1 || warn "boot screen not applied"
    fi
}

# -----------------------------------------------------------------------------
sk_verify() {
    # sk_verify <ip the SIEM should use for the collector>
    local siem_target="${1:-${NODE_IP}}"
    log "Checking everything"
    for s in seceoknight-indexer seceoknight-manager filebeat; do
        printf "%-22s %s\n" "$s" "$(systemctl is-active "$s")"
    done
    echo
    echo "Indexer:"
    sk_single_node_replicas
    curl -sk -u "admin:${IDX_ADMIN_PASS}" "https://127.0.0.1:9200/_cluster/health?pretty" | grep -E '"cluster_name"|"status"' || warn "indexer health not readable"
    echo
    echo "Manager API:"
    local token
    token=$(curl -sk -u "${API_USER}:${API_PASS}" -X POST "https://127.0.0.1:55000/security/user/authenticate?raw=true" || true)
    if [ "${#token}" -gt 100 ]; then
        curl -sk -H "Authorization: Bearer ${token}" "https://127.0.0.1:55000/?pretty=true" | grep '"title"' || true
    else
        warn "API login with ${API_USER} failed"
    fi
    echo
    echo "Waiting 60 seconds for the first alerts to reach the indexer..."
    sleep 60
    curl -sk -u "admin:${IDX_ADMIN_PASS}" "https://127.0.0.1:9200/_cat/indices/seceoknight-*?v&h=index,docs.count" || true
    echo
    echo "SeceoKnight SIEM backend/.env for this collector:"
    echo "  SECEOKNIGHT_HOST=${siem_target}"
    echo "  SECEOKNIGHT_PORT=55000"
    echo "  SECEOKNIGHT_USERNAME=${API_USER}"
    echo "  SECEOKNIGHT_PASSWORD=${API_PASS}"
    echo "  OPENSEARCH_HOST=${siem_target}"
    echo "  OPENSEARCH_PORT=9200"
    echo "  OPENSEARCH_USERNAME=admin"
    echo "  OPENSEARCH_PASSWORD=${IDX_ADMIN_PASS}"
    echo "  SECEOKNIGHT_INDEX=seceoknight-alerts-*"
    echo "  SECEOKNIGHT_VULN_INDEX=seceoknight-states-vulnerabilities-*"
    echo "  SECEOKNIGHT_INVENTORY_PREFIX=seceoknight-states-inventory-"
    echo
    echo "Certificates are kept in ${CERT_DIR}."
}
