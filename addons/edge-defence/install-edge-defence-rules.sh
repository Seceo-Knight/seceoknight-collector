#!/bin/bash
# SeceoKnight Edge Defence rules for the collector: turns the Edge Defence events
# (blocks, AI phishing, AI malware, web attacks, tampering, PCs offline) into alerts.
# One command on the collector, safe to run again:
#
#   sudo bash addons/edge-defence/install-edge-defence-rules.sh
#
# The events come from the SeceoKnight agent on the Edge Defence machine (the AI machine);
# the Edge Defence installer sets that up. Works on the SeceoKnight collector and older Wazuh servers.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GREEN='\033[0;32m'; RED='\033[0;31m'; NC='\033[0m'
ok()  { echo -e "${GREEN}[✓]${NC} $1"; }
die() { echo -e "${RED}[✗] $1${NC}"; exit 1; }
[[ $EUID -eq 0 ]] || die "Run it as root (sudo -i)"

if [[ -f /opt/seceoknight/etc/ossec.conf ]]; then
  DIR=/opt/seceoknight; OWNER=seceoknight; SVC=seceoknight-manager
elif [[ -f /var/ossec/etc/ossec.conf ]]; then
  DIR=/var/ossec; OWNER=wazuh; SVC=wazuh-manager
else
  die "No SeceoKnight manager found (install the collector first)"
fi
CONF=$DIR/etc/ossec.conf; RULES=$DIR/etc/rules/seceoknight-edge-defence.xml; LOCAL=$DIR/etc/rules/local_rules.xml
ok "Manager: $DIR ($SVC)"

for id in 100800 100801 100802 100803 100804 100810 100811 100812 100813 100814; do
  grep -q "id=\"$id\"" "$LOCAL" 2>/dev/null && die "Rule $id is already in $LOCAL. Remove it there, then run this again."
done

STAMP=$(date +%Y%m%d-%H%M%S)
cp -a "$CONF" "$CONF.before-edge-$STAMP"
[[ -f "$RULES" ]] && cp -a "$RULES" "$RULES.before-edge-$STAMP" || true
restore() {
  cp -a "$CONF.before-edge-$STAMP" "$CONF"
  if [[ -f "$RULES.before-edge-$STAMP" ]]; then cp -a "$RULES.before-edge-$STAMP" "$RULES"; else rm -f "$RULES"; fi
  systemctl restart "$SVC" || true
}

install -m 0660 -o "$OWNER" -g "$OWNER" "$HERE/edge-defence-rules.xml" "$RULES"
if ! grep -q "<rule_dir>etc/rules</rule_dir>" "$CONF"; then
  python3 - "$CONF" <<'PY'
import sys
p = sys.argv[1]; s = open(p).read()
i = s.index("<ruleset>") + len("<ruleset>")
open(p, "w").write(s[:i] + "\n    <rule_dir>etc/rules</rule_dir>" + s[i:])
PY
fi
ok "Rules installed: $RULES"

ANALYSISD=$(ls "$DIR"/bin/*-analysisd 2>/dev/null | head -1)
if [[ -n "$ANALYSISD" ]] && ! "$ANALYSISD" -t >/tmp/sk-edge-check.log 2>&1; then
  tail -5 /tmp/sk-edge-check.log
  restore; die "The new rules did not pass the manager's check. The original files are back."
fi
systemctl restart "$SVC" || { restore; die "The manager did not start. The original files are back."; }
sleep 3
systemctl is-active --quiet "$SVC" || { restore; die "The manager is not running. The original files are back."; }
ok "Manager running with the Edge Defence rules"
