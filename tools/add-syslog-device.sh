#!/bin/bash
# =============================================================================
# SeceoKnight: let network devices (FortiGate, routers, switches, other firewalls)
# send their logs (syslog, UDP 514) to this collector. Works for any client.
#
#   sudo bash tools/add-syslog-device.sh --detect
#        listens 30 seconds and shows which devices are already sending logs here
#   sudo bash tools/add-syslog-device.sh 10.0.0.1 10.0.0.2 172.16.5.0/24
#        allows those devices (single IPs or whole ranges), as many as you like
#   sudo bash tools/add-syslog-device.sh --list
#        shows the devices that are allowed now
#
# For each device it does both parts: adds it to the manager's syslog setting
# (<allowed-ips> in ossec.conf) and opens UDP 514 in the firewall for it only.
# Safe to run again: devices already allowed are kept, nothing is doubled.
# If the manager does not start with the new setting, the old one is put back.
# =============================================================================
set -uo pipefail
GREEN='\033[0;32m'; RED='\033[0;31m'; YEL='\033[1;33m'; NC='\033[0m'
ok()   { echo -e "${GREEN}[OK]${NC} $1"; }
warn() { echo -e "${YEL}[!]${NC} $1"; }
die()  { echo -e "${RED}[X] $1${NC}"; exit 1; }
[[ $EUID -eq 0 ]] || die "Run as root: sudo bash tools/add-syslog-device.sh ..."

if [[ -f /opt/seceoknight/etc/ossec.conf ]]; then DIR=/opt/seceoknight; SVC=seceoknight-manager
elif [[ -f /var/ossec/etc/ossec.conf ]]; then DIR=/var/ossec; SVC=wazuh-manager
else die "No SeceoKnight manager found on this machine"; fi
CONF="$DIR/etc/ossec.conf"

[[ $# -gt 0 ]] || { sed -n '3,14p' "$0" | sed 's/^# \{0,1\}//'; exit 1; }

# ── --list ───────────────────────────────────────────────────────────────────
if [[ "$1" == "--list" ]]; then
  python3 - "$CONF" <<'PY'
import re, sys
s = open(sys.argv[1]).read()
found = False
for b in re.findall(r"<remote>.*?</remote>", s, flags=re.S):
    if "<connection>syslog</connection>" in b:
        port = (re.findall(r"<port>\s*(\d+)\s*</port>", b) or ["514"])[0]
        ips = re.findall(r"<allowed-ips>\s*([^<\s]+)\s*</allowed-ips>", b)
        print(f"  syslog port {port}: " + (", ".join(ips) if ips else "(nobody allowed)"))
        found = True
if not found:
    print("  no syslog devices set up yet")
PY
  exit 0
fi

# ── --detect ─────────────────────────────────────────────────────────────────
if [[ "$1" == "--detect" ]]; then
  command -v tcpdump >/dev/null || { apt-get install -y tcpdump >/dev/null 2>&1 || dnf install -y tcpdump >/dev/null 2>&1; }
  command -v tcpdump >/dev/null || die "tcpdump is missing and could not be installed"
  echo "Listening 30 seconds for devices sending logs to UDP 514..."
  SRC=$(timeout 30 tcpdump -n -l -i any udp dst port 514 2>/dev/null \
        | grep -oE 'IP6? [0-9a-fA-F:.]+\.[0-9]+ >' | sed -E 's/^IP6? //; s/\.[0-9]+ >$//' | sort | uniq -c | sort -rn)
  if [[ -z "$SRC" ]]; then
    warn "Nothing arrived. Set the device to send syslog to this machine ($(hostname -I | awk '{print $1}'), UDP 514), then run this again."
    exit 0
  fi
  echo "Devices sending logs here (packets in 30 s, address):"
  echo "$SRC" | sed 's/^/  /'
  IPS=$(echo "$SRC" | awk '{print $2}' | tr '\n' ' ')
  echo
  echo "To allow them all, run:"
  echo "  sudo bash $0 $IPS"
  exit 0
fi

# ── add devices ──────────────────────────────────────────────────────────────
ADD=()
for a in "$@"; do
  python3 -c 'import ipaddress,sys; ipaddress.ip_network(sys.argv[1], strict=False)' "$a" 2>/dev/null \
    || die "'$a' is not an IP address or range (examples: 10.0.0.1  or  10.0.0.0/24)"
  ADD+=("$a")
done

STAMP=$(date +%Y%m%d-%H%M%S)
cp -a "$CONF" "$CONF.before-syslog-$STAMP"

python3 - "$CONF" "${ADD[@]}" <<'PY'
import re, sys
p, add = sys.argv[1], sys.argv[2:]
s = open(p).read()
# the existing syslog receiver on UDP 514 (hand-made, or from the threat-intel add-on), if any
target = None
for m in re.finditer(r"<remote>.*?</remote>", s, flags=re.S):
    b = m.group(0)
    if "<connection>syslog</connection>" not in b:
        continue
    port = (re.findall(r"<port>\s*(\d+)\s*</port>", b) or ["514"])[0]
    proto = (re.findall(r"<protocol>\s*(\w+)\s*</protocol>", b) or ["udp"])[0].lower()
    if port == "514" and "udp" in proto:
        target = m
        break
if target is None:
    block = "<remote>\n    <connection>syslog</connection>\n    <port>514</port>\n    <protocol>udp</protocol>\n" + \
            "".join(f"    <allowed-ips>{a}</allowed-ips>\n" for a in add) + "  </remote>"
    j = s.rindex("</ossec_config>")
    s = s[:j] + "  <!-- SeceoKnight: syslog devices (tools/add-syslog-device.sh) -->\n  " + block + "\n" + s[j:]
    print("new", " ".join(add))
else:
    b = target.group(0)
    have = set(re.findall(r"<allowed-ips>\s*([^<\s]+)\s*</allowed-ips>", b))
    new = [a for a in add if a not in have]
    if new:
        ins = "".join(f"    <allowed-ips>{a}</allowed-ips>\n" for a in new)
        k = b.rindex("</remote>")
        b2 = b[:k].rstrip(" ") + ins + "  </remote>"
        s = s[:target.start()] + b2 + s[target.end():]
    print("added", " ".join(new) if new else "(all were already allowed)")
open(p, "w").write(s)
PY
[[ $? -eq 0 ]] || { cp -a "$CONF.before-syslog-$STAMP" "$CONF"; die "Could not change $CONF, nothing changed"; }
ok "Manager setting: ${ADD[*]} may send syslog (UDP 514)"

# firewall: UDP 514 only from these devices
for a in "${ADD[@]}"; do
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow from "$a" to any port 514 proto udp >/dev/null
  elif command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd -q --permanent --add-rich-rule="rule family=ipv4 source address=$a port port=514 protocol=udp accept" || true
  fi
done
if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
  ok "Firewall (ufw): UDP 514 open for ${ADD[*]} only"
elif command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd -q --reload || true
  ok "Firewall (firewalld): UDP 514 open for ${ADD[*]} only"
else
  warn "No active firewall found: nothing to open"
fi

systemctl restart "$SVC" || true
sleep 8
if systemctl is-active --quiet "$SVC" && ss -ulnp 2>/dev/null | grep -q ':514 '; then
  rm -f "$CONF.before-syslog-$STAMP"
  ok "Manager restarted and listening on UDP 514"
else
  cp -a "$CONF.before-syslog-$STAMP" "$CONF"; systemctl restart "$SVC" || true
  die "The manager did not start with the new setting; the old ossec.conf is back. See $DIR/logs/ossec.log"
fi

echo
echo "Allowed now:"; bash "$0" --list
echo "Check in a few minutes:  grep -c '\"fortigate' $DIR/logs/alerts/alerts.json   (FortiGate)"
