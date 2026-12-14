#!/bin/bash
# SeceoKnight Breach Monitor: company email addresses found in data breaches and stealer logs.
# Manager side, one command, safe to run again:
#
#   sudo bash addons/breach-monitor/install-breach-monitor.sh
#
# Then add each company domain (asks for its XposedOrNot key, hidden):
#   seceoknight-breach-monitor add-domain gpcregulatory.com
#
# Works on the SeceoKnight collector (/opt/seceoknight) and on older Wazuh servers (/var/ossec).
# Nothing is installed inside the manager's own folder except the rules file, so upgrades never touch it.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GREEN='\033[0;32m'; RED='\033[0;31m'; YEL='\033[1;33m'; NC='\033[0m'
ok()   { echo -e "${GREEN}[✓]${NC} $1"; }
warn() { echo -e "${YEL}[!]${NC} $1"; }
die()  { echo -e "${RED}[✗] $1${NC}"; exit 1; }
[[ $EUID -eq 0 ]] || die "Run it as root (sudo -i)"

if [[ -f /opt/seceoknight/etc/ossec.conf ]]; then
  DIR=/opt/seceoknight; OWNER=seceoknight; SVC=seceoknight-manager
elif [[ -f /var/ossec/etc/ossec.conf ]]; then
  DIR=/var/ossec; OWNER=wazuh; SVC=wazuh-manager
else
  die "No SeceoKnight manager found (install the collector first)"
fi
CONF=$DIR/etc/ossec.conf; RULEFILE=$DIR/etc/rules/seceoknight-breach.xml
APP=/opt/seceoknight-breach-monitor; STATE=/var/lib/seceoknight-breach-monitor; LOGS=/var/log/seceoknight-breach-monitor
SETTINGS=/etc/seceoknight-breach-monitor.conf; ALERTS=$LOGS/alerts.json
ok "Manager: $DIR ($SVC)"

# ── 1. Python 3.6 or newer (standard library only, nothing to install) ──
PY=$(command -v python3 || true)
[[ -n "$PY" ]] || die "python3 is missing (Ubuntu: apt install -y python3 ; Amazon Linux: dnf install -y python3)"
"$PY" -c 'import sys,sqlite3,ssl; sys.exit(0 if sys.version_info >= (3,6) else 1)' || die "python3 3.6 or newer with sqlite3 and ssl is needed"
ok "Python: $("$PY" --version 2>&1)"

# ── 2. the program, settings, folders ──
install -d -m 0755 "$APP"; install -d -m 0700 "$STATE"; install -d -m 0750 "$LOGS"
install -m 0750 "$HERE/breach_monitor.py" "$APP/breach_monitor.py"
cat > /usr/local/bin/seceoknight-breach-monitor <<EOF
#!/bin/sh
exec $PY $APP/breach_monitor.py "\$@"
EOF
chmod 0755 /usr/local/bin/seceoknight-breach-monitor
touch "$ALERTS"; chmod 0640 "$ALERTS"
seceoknight-breach-monitor init-config >/dev/null
chmod 0600 "$SETTINGS"
ok "Program in $APP, command: seceoknight-breach-monitor (settings $SETTINGS, private)"

# ── 3. an old copy of the breach monitor (it lived inside the manager folder) ──
for t in seceoknight-daily seceoknight-weekly; do
  if [[ -f /etc/systemd/system/$t.service ]] && grep -q "breach-monitor" /etc/systemd/system/$t.service; then
    systemctl disable --now "$t.timer" >/dev/null 2>&1 || true
    warn "Old breach monitor timer $t switched off (replaced by this add-on)"
  fi
done

# ── 4. rules and the log the manager reads (backups first, put back if the manager refuses) ──
STAMP=$(date +%Y%m%d-%H%M%S)
cp -a "$CONF" "$CONF.before-breach-$STAMP"
[[ -f "$RULEFILE" ]] && cp -a "$RULEFILE" "$RULEFILE.before-breach-$STAMP"
restore() {
  cp -a "$CONF.before-breach-$STAMP" "$CONF"
  if [[ -f "$RULEFILE.before-breach-$STAMP" ]]; then cp -a "$RULEFILE.before-breach-$STAMP" "$RULEFILE"; else rm -f "$RULEFILE"; fi
  systemctl restart "$SVC" || true
}

# rule IDs 100600-100609 must not be used by any other rule file
CLASH=$(grep -l -E 'id="10060[0-9]"' "$DIR"/etc/rules/*.xml 2>/dev/null | grep -v "/seceoknight-breach.xml$" || true)
if [[ -n "$CLASH" ]]; then
  die "Rule IDs 100600-100609 are already used in: $CLASH (an old breach monitor?). Remove those rules first, then run this again."
fi
install -m 0660 -o "$OWNER" -g "$OWNER" "$HERE/breach-rules.xml" "$RULEFILE"
ok "Rules 100600-100608 in $RULEFILE"

"$PY" - "$CONF" "$ALERTS" <<'PY'
import re, sys
p, alerts = sys.argv[1], sys.argv[2]
s = open(p).read()
# an old breach monitor read a log inside the manager folder: drop that block
s = re.sub(r"\s*<localfile>\s*<log_format>json</log_format>\s*<location>[^<]*breach-monitor/logs/breach_collector\.log</location>\s*</localfile>", "", s)
mark = "<!-- SeceoKnight Breach Monitor -->"
if mark not in s:
    block = "\n  %s\n  <localfile>\n    <log_format>json</log_format>\n    <location>%s</location>\n  </localfile>\n" % (mark, alerts)
    j = s.rindex("</ossec_config>")
    s = s[:j] + block + s[j:]
open(p, "w").write(s)
PY
ok "ossec.conf: the manager reads $ALERTS"

ANALYSISD=$(ls "$DIR"/bin/*-analysisd 2>/dev/null | head -1 || true)
if [[ -n "$ANALYSISD" ]] && ! "$ANALYSISD" -t >/tmp/sk-breach-check.log 2>&1; then
  tail -5 /tmp/sk-breach-check.log
  restore; die "The new settings did not pass the manager's check. The original files are back."
fi
systemctl restart "$SVC" || { restore; die "The manager did not start. The original files are back."; }
sleep 3
systemctl is-active --quiet "$SVC" || { restore; die "The manager did not stay running. The original files are back."; }
ok "Manager checked the rules and restarted"

# ── 5. daily timer (02:30 plus up to 30 minutes, runs after a missed night) and log rotation ──
cat > /etc/systemd/system/seceoknight-breach-monitor.service <<EOF
[Unit]
Description=SeceoKnight Breach Monitor (daily check of company domains)
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=$PY $APP/breach_monitor.py run
SuccessExitStatus=1
Nice=10
EOF
cat > /etc/systemd/system/seceoknight-breach-monitor.timer <<'EOF'
[Unit]
Description=SeceoKnight Breach Monitor daily timer
[Timer]
OnCalendar=*-*-* 02:30:00
RandomizedDelaySec=1800
Persistent=true
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now seceoknight-breach-monitor.timer >/dev/null
cat > /etc/logrotate.d/seceoknight-breach-monitor <<EOF
$LOGS/*.json $LOGS/*.log {
    weekly
    rotate 12
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
}
EOF
ok "Daily check at about 02:30 (timer seceoknight-breach-monitor.timer), logs rotated weekly"

echo
seceoknight-breach-monitor check-config || true
echo
echo "Next:"
echo "  1. Add each company domain (asks for the XposedOrNot key of that domain, hidden):"
echo "       seceoknight-breach-monitor add-domain <your-domain>"
echo "  2. Check now instead of waiting for the night:  seceoknight-breach-monitor run"
echo "  3. See the result any time:                     seceoknight-breach-monitor status"
echo "  4. Test the rules and the SOAR without a real breach:  seceoknight-breach-monitor test-alert"
