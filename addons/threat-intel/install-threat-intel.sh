#!/bin/bash
# SeceoKnight Threat Intelligence add-on: AbuseIPDB malicious IPs, FortiGate brute force, DLP and USB rules.
# Manager side, one command, safe to run again:
#
#   sudo bash addons/threat-intel/install-threat-intel.sh --key ABUSEIPDB_KEY [--fortigate FORTIGATE_IP]
#
# --key        free API key from https://www.abuseipdb.com/account/api. Without it only your own IPs
#              (etc/lists/abuseipdb-local) are flagged. Add it later by running this again with it.
# --fortigate  the FortiGate's IP. Turns on: syslog from the FortiGate (UDP 514) and the block list
#              http://COLLECTOR_IP:8080/blocked_ips.txt, both reachable only from that IP.
#
# Works on the SeceoKnight collector (/opt/seceoknight) and on older Wazuh servers (/var/ossec).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GREEN='\033[0;32m'; RED='\033[0;31m'; YEL='\033[1;33m'; NC='\033[0m'
ok()   { echo -e "${GREEN}[✓]${NC} $1"; }
warn() { echo -e "${YEL}[!]${NC} $1"; }
die()  { echo -e "${RED}[✗] $1${NC}"; exit 1; }
[[ $EUID -eq 0 ]] || die "Run it as root (sudo -i)"

KEY=""; FGT=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --key)       KEY="${2:-}"; shift 2 ;;
    --fortigate) FGT="${2:-}"; shift 2 ;;
    *) die "Unknown option $1 (use --key ABUSEIPDB_KEY and/or --fortigate FORTIGATE_IP)" ;;
  esac
done
[[ -z "$KEY" || "$KEY" =~ ^[A-Za-z0-9]{20,}$ ]] || die "The AbuseIPDB key has unexpected characters"
if [[ -n "$FGT" ]]; then
  python3 -c 'import ipaddress,sys; ipaddress.IPv4Address(sys.argv[1])' "$FGT" 2>/dev/null \
    || die "--fortigate must be an IPv4 address, for example 192.168.1.1"
fi

if [[ -f /opt/seceoknight/etc/ossec.conf ]]; then
  DIR=/opt/seceoknight; OWNER=seceoknight; SVC=seceoknight-manager
elif [[ -f /var/ossec/etc/ossec.conf ]]; then
  DIR=/var/ossec; OWNER=wazuh; SVC=wazuh-manager
else
  die "No SeceoKnight manager found (install the collector first)"
fi
LISTS=$DIR/etc/lists; CONF=$DIR/etc/ossec.conf; LOCAL=$DIR/etc/rules/local_rules.xml
RULES=$DIR/etc/rules/seceoknight-threat-intel.xml
ok "Manager: $DIR ($SVC)"

# ── 1. AbuseIPDB key ──
if [[ -n "$KEY" ]]; then
  (umask 077; printf 'ABUSEIPDB_KEY=%s\n' "$KEY" > /etc/seceoknight-abuseipdb.env)
  ok "AbuseIPDB key saved in /etc/seceoknight-abuseipdb.env (root only)"
elif [[ -f /etc/seceoknight-abuseipdb.env ]]; then
  ok "Using the AbuseIPDB key in /etc/seceoknight-abuseipdb.env"
else
  warn "No AbuseIPDB key: only your own IPs (abuseipdb-local) are flagged. Add the key later by running this again with --key."
fi

# ── 2. the same rule IDs must not exist twice (for example pasted by hand into local_rules.xml) ──
IDS="100200 100201 100500 100501 100502 100503 100504 100950 101103 101104 101105 101106 111000"
for id in $IDS; do
  if grep -q "id=\"$id\"" "$LOCAL" 2>/dev/null; then
    die "Rule $id is already in $LOCAL (the old hand-made rules?). Remove those rules from that file, then run this again."
  fi
done

# ── 3. lists ──
for f in abuseipdb_blacklist abuseipdb-local ip-allowlist; do
  [[ -f "$LISTS/$f" ]] || touch "$LISTS/$f"
  chown "$OWNER:$OWNER" "$LISTS/$f"; chmod 660 "$LISTS/$f"
done
ok "Lists in $LISTS: abuseipdb_blacklist (built daily), abuseipdb-local (your own IPs), ip-allowlist (never flagged)"

# ── 4. backups, then rules and ossec.conf ──
STAMP=$(date +%Y%m%d-%H%M%S)
cp -a "$CONF" "$CONF.before-threat-intel-$STAMP"
[[ -f "$RULES" ]] && cp -a "$RULES" "$RULES.before-threat-intel-$STAMP" || true
restore() {
  cp -a "$CONF.before-threat-intel-$STAMP" "$CONF"
  if [[ -f "$RULES.before-threat-intel-$STAMP" ]]; then cp -a "$RULES.before-threat-intel-$STAMP" "$RULES"; else rm -f "$RULES"; fi
  systemctl restart "$SVC" || true
}

install -m 0660 -o "$OWNER" -g "$OWNER" "$HERE/threat-intel-rules.xml" "$RULES"
ok "Rules installed: $RULES (AbuseIPDB, brute force, USB, DLP)"

python3 - "$CONF" "$FGT" <<'PY'
import re, sys
p, fgt = sys.argv[1], sys.argv[2]
s = open(p).read()
i = s.index("<ruleset>") + len("<ruleset>")
adds = []
if "<list>etc/lists/abuseipdb_blacklist</list>" not in s:
    adds.append("<list>etc/lists/abuseipdb_blacklist</list>")
if "<rule_dir>etc/rules</rule_dir>" not in s:
    adds.append("<rule_dir>etc/rules</rule_dir>")
if adds:
    s = s[:i] + "".join(f"\n    {a}" for a in adds) + s[i:]
if fgt:
    mark = "<!-- SeceoKnight threat-intel: FortiGate syslog -->"
    block = f"""{mark}
  <remote>
    <connection>syslog</connection>
    <port>514</port>
    <protocol>udp</protocol>
    <allowed-ips>{fgt}</allowed-ips>
  </remote>
"""
    if mark in s:
        # keep devices added later with tools/add-syslog-device.sh
        m0 = re.search(re.escape(mark) + r".*?</remote>\n", s, flags=re.S)
        keep = [ip for ip in re.findall(r"<allowed-ips>\s*([^<\s]+)\s*</allowed-ips>", m0.group(0)) if ip != fgt]
        extra = "".join(f"    <allowed-ips>{ip}</allowed-ips>\n" for ip in keep)
        blk = block.replace("  </remote>", extra + "  </remote>", 1) if extra else block
        s = s[:m0.start()] + blk + s[m0.end():]
    else:
        # a syslog receiver on UDP 514 made by hand or by tools/add-syslog-device.sh: add the FortiGate there
        # (two receivers on the same port stop the manager)
        other = None
        for m1 in re.finditer(r"<remote>.*?</remote>", s, flags=re.S):
            b1 = m1.group(0)
            if "<connection>syslog</connection>" in b1 and (re.findall(r"<port>\s*(\d+)\s*</port>", b1) or ["514"])[0] == "514":
                other = m1
                break
        if other:
            b1 = other.group(0)
            if f"<allowed-ips>{fgt}</allowed-ips>" not in b1:
                k = b1.rindex("</remote>")
                b1 = b1[:k].rstrip(" ") + f"    <allowed-ips>{fgt}</allowed-ips>\n  </remote>"
                s = s[:other.start()] + b1 + s[other.end():]
        else:
            j = s.rindex("</ossec_config>")
            s = s[:j] + "  " + block + "\n" + s[j:]
open(p, "w").write(s)
PY
ok "ossec.conf: list registered${FGT:+, syslog from the FortiGate $FGT on UDP 514}"

ANALYSISD=$(ls "$DIR"/bin/*-analysisd 2>/dev/null | head -1)
if [[ -n "$ANALYSISD" ]] && ! "$ANALYSISD" -t >/tmp/sk-threat-intel-check.log 2>&1; then
  tail -5 /tmp/sk-threat-intel-check.log
  restore; die "The new settings did not pass the manager's check. The original files are back."
fi
ok "Settings checked by the manager"

# ── 5. FortiGate: block list on port 8080 and firewall ──
if [[ -n "$FGT" ]]; then
  mkdir -p /var/www/seceoknight-feed
  touch /var/www/seceoknight-feed/blocked_ips.txt; chmod 755 /var/www/seceoknight-feed; chmod 644 /var/www/seceoknight-feed/blocked_ips.txt
  if ! command -v nginx >/dev/null; then
    if command -v apt-get >/dev/null; then DEBIAN_FRONTEND=noninteractive apt-get install -y nginx >/dev/null
    else dnf install -y nginx >/dev/null; systemctl enable --now nginx >/dev/null 2>&1 || true; fi
  fi
  SITE_CONF="server {
    # SeceoKnight threat-intel: block list for the FortiGate
    listen 8080;
    server_name _;
    root /var/www/seceoknight-feed;
    location = /blocked_ips.txt {
        allow $FGT;
        allow 127.0.0.1;
        deny all;
        default_type text/plain;
        add_header Cache-Control \"no-store\";
    }
    location / { return 404; }
}"
  if [[ -d /etc/nginx/sites-available ]]; then
    SITE=/etc/nginx/sites-available/seceoknight-feed
    echo "$SITE_CONF" > "$SITE"; ln -sf "$SITE" /etc/nginx/sites-enabled/seceoknight-feed
  else
    SITE=/etc/nginx/conf.d/seceoknight-feed.conf
    echo "$SITE_CONF" > "$SITE"
  fi
  if nginx -t >/tmp/sk-feed-nginx.log 2>&1 && systemctl reload nginx; then
    ok "Block list served on port 8080, only to $FGT"
  else
    tail -3 /tmp/sk-feed-nginx.log; rm -f "$SITE" /etc/nginx/sites-enabled/seceoknight-feed; systemctl reload nginx || true
    warn "The web server did not accept the block list site (see above). Alerts still work; the FortiGate block list is off."
  fi

  if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
    ufw allow from "$FGT" to any port 514 proto udp >/dev/null
    ufw allow from "$FGT" to any port 8080 proto tcp >/dev/null
    ok "Firewall: UDP 514 and TCP 8080 open only for $FGT"
  elif command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-rich-rule="rule family=ipv4 source address=$FGT port port=514 protocol=udp accept" >/dev/null
    firewall-cmd --permanent --add-rich-rule="rule family=ipv4 source address=$FGT port port=8080 protocol=tcp accept" >/dev/null
    firewall-cmd --reload >/dev/null
    ok "Firewall: UDP 514 and TCP 8080 open only for $FGT"
  else
    warn "No active firewall found: make sure UDP 514 and TCP 8080 are reachable from $FGT"
  fi
fi

# ── 5b. Windows agents: watch every user's Desktop, Downloads and Documents (DLP rules), send the Sysmon log ──
# One central setting (shared agent.conf, group "default"): every Windows agent picks it up within ~10 minutes,
# whatever the user names are (C:\Users\* covers all of them). Safe to run again: the block is replaced.
SHARED="$DIR/etc/shared/default"
if [[ -d "$SHARED" ]]; then
  ACONF="$SHARED/agent.conf"
  [[ -f "$ACONF" ]] || { printf '<agent_config>\n</agent_config>\n' > "$ACONF"; chown "$OWNER:$OWNER" "$ACONF"; chmod 660 "$ACONF"; }
  cp -a "$ACONF" "$ACONF.before-threat-intel-$STAMP"
  python3 - "$ACONF" <<'PY2'
import re, sys
p = sys.argv[1]
s = open(p).read()
start, end = "<!-- SeceoKnight threat-intel: Windows endpoints -->", "<!-- /SeceoKnight threat-intel: Windows endpoints -->"
s = re.sub(r"\n?" + re.escape(start) + r".*?" + re.escape(end) + r"\n?", "\n", s, flags=re.S)
dirs = ",".join(f"C:\\Users\\*\\{f}" for f in ("Desktop", "Documents")) + "," + \
       ",".join(f"C:\\Users\\*\\OneDrive*\\{f}" for f in ("Desktop", "Documents"))
downloads = "C:\\Users\\*\\Downloads"
# every file is watched; one fingerprint (SHA-256) instead of three keeps the first scan as short as possible.
# Downloads also gets MD5: the malware-response add-on (rules 100002, 100003) matches files by MD5.
sysmon = "" if "<location>Microsoft-Windows-Sysmon/Operational</location>" in s else """
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>"""
block = f"""{start}
<agent_config os="Windows">
  <syscheck>
    <directories realtime="yes" check_md5sum="no" check_sha1sum="no">{dirs}</directories>
    <directories realtime="yes" check_md5sum="yes" check_sha1sum="no">{downloads}</directories>
    <ignore type="sregex">desktop.ini$|.tmp$|.crdownload$|.partial$</ignore>
  </syscheck>{sysmon}
</agent_config>
{end}
"""
s = s.rstrip("\n") + "\n\n" + block
open(p, "w").write(s)
PY2
  VERIFY=$(ls "$DIR"/bin/*verify-agent-conf* 2>/dev/null | head -1 || true)
  if [[ -n "$VERIFY" ]] && ! "$VERIFY" -f "$ACONF" >/tmp/sk-threat-intel-agentconf.log 2>&1; then
    tail -3 /tmp/sk-threat-intel-agentconf.log
    cp -a "$ACONF.before-threat-intel-$STAMP" "$ACONF"
    warn "The Windows agent settings were not accepted, nothing changed there (see above)"
  else
    ok "Windows agents: Desktop, Downloads and Documents of every user watched (DLP), Sysmon log sent"
  fi
else
  warn "No $SHARED folder: set the Windows agent folders by hand (README section 3)"
fi

# ── 6. update script and daily schedule ──
install -m 0755 "$HERE/update-seceoknight-abuseipdb.sh" /usr/local/bin/update-seceoknight-abuseipdb.sh
cat > /etc/cron.d/seceoknight-abuseipdb-update <<CRON
# SeceoKnight: refresh the AbuseIPDB malicious IP list every day at 05:15
15 5 * * * root /usr/local/bin/update-seceoknight-abuseipdb.sh >> /var/log/seceoknight-abuseipdb-update.log 2>&1
CRON
chmod 644 /etc/cron.d/seceoknight-abuseipdb-update
ok "Daily update at 05:15 (log: /var/log/seceoknight-abuseipdb-update.log)"

# ── 7. first update (restarts the manager when the list changed) ──
if ! /usr/local/bin/update-seceoknight-abuseipdb.sh; then
  warn "The AbuseIPDB update did not finish (see above). Restarting the manager with the new rules anyway."
fi
systemctl restart "$SVC" || { restore; die "The manager did not start. The original files are back."; }
sleep 3
systemctl is-active --quiet "$SVC" || { restore; die "The manager is not running. The original files are back."; }
ok "Manager running with the threat intelligence rules"

echo
if [[ -n "$FGT" ]]; then
  IP=$(hostname -I | awk '{print $1}')
  echo "On the FortiGate: send syslog to $IP (UDP 514), and add this in your firewall as an External Connector (IP Address threat feed):"
  echo "   http://$IP:8080/blocked_ips.txt"
  echo "(steps: addons/threat-intel/README.md)"
else
  echo "FortiGate not set up. To add it later: run this again with --fortigate FORTIGATE_IP"
fi
echo "Windows: USB alerts need \"Audit PNP Activity\" on each PC, Sysmon alerts need Sysmon installed (README section 3)."
