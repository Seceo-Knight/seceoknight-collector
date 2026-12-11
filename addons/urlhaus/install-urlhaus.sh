#!/bin/bash
# SeceoKnight URLhaus add-on: alerts when a Windows computer looks up or connects to a malware site
# from the URLhaus list (rules 100702 DNS lookup, 100703 connection). Manager side, one command,
# safe to run again:
#
#   sudo bash addons/urlhaus/install-urlhaus.sh            (asks for the abuse.ch Auth-Key, hidden)
#   sudo bash addons/urlhaus/install-urlhaus.sh --new-key  (replace the saved Auth-Key)
#   sudo bash addons/urlhaus/install-urlhaus.sh --remove
#
# The abuse.ch Auth-Key is free: https://auth.abuse.ch (log in, then "Optional" > Auth-Key).
# It is asked only the first time and kept in /etc/seceoknight-urlhaus.env (root only).
# --remove    takes the add-on out again (rules, lists, schedule).
#
# Needs on the Windows computers: Sysmon with DNS logging (event 22) and its log sent to the
# collector (the threat-intel add-on sends it). Works on the SeceoKnight collector (/opt/seceoknight)
# and on older Wazuh servers (/var/ossec).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GREEN='\033[0;32m'; RED='\033[0;31m'; YEL='\033[1;33m'; NC='\033[0m'
ok()   { echo -e "${GREEN}[✓]${NC} $1"; }
warn() { echo -e "${YEL}[!]${NC} $1"; }
die()  { echo -e "${RED}[✗] $1${NC}"; exit 1; }
[[ $EUID -eq 0 ]] || die "Run it as root (sudo -i)"

ENV_FILE=/etc/seceoknight-urlhaus.env
AUTHKEY=""; REMOVE=no; NEWKEY=no
while [[ $# -gt 0 ]]; do
  case "$1" in
    --new-key)  NEWKEY=yes; shift ;;
    --remove)   REMOVE=yes; shift ;;
    *) die "Unknown option $1 (use --new-key or --remove)" ;;
  esac
done
if [[ "$REMOVE" == "no" ]] && { [[ "$NEWKEY" == "yes" ]] || ! grep -q '^URLHAUS_AUTH_KEY=.' "$ENV_FILE" 2>/dev/null; }; then
  echo "abuse.ch Auth-Key (free at https://auth.abuse.ch). The key is not shown while you paste it."
  read -r -s -p "Auth-Key: " AUTHKEY; echo
  AUTHKEY="${AUTHKEY//[[:space:]]/}"
  [[ "$AUTHKEY" =~ ^[A-Za-z0-9]{20,}$ ]] || die "That does not look like an Auth-Key (letters and digits only, at least 20)"
fi

if [[ -f /opt/seceoknight/etc/ossec.conf ]]; then
  DIR=/opt/seceoknight; OWNER=seceoknight; SVC=seceoknight-manager
elif [[ -f /var/ossec/etc/ossec.conf ]]; then
  DIR=/var/ossec; OWNER=wazuh; SVC=wazuh-manager
else
  die "No SeceoKnight manager found (install the collector first)"
fi
CONF=$DIR/etc/ossec.conf; LISTS=$DIR/etc/lists/urlhaus; RULES=$DIR/etc/rules/seceoknight-urlhaus.xml
LIST_D="etc/lists/urlhaus/urlhaus_domains"; LIST_I="etc/lists/urlhaus/urlhaus_ips"
ok "Manager: $DIR ($SVC)"

STAMP=$(date +%Y%m%d-%H%M%S)
cp -a "$CONF" "$CONF.before-urlhaus-$STAMP"
[[ -f "$RULES" ]] && cp -a "$RULES" "$RULES.before-urlhaus-$STAMP" || true
restore() {
  cp -a "$CONF.before-urlhaus-$STAMP" "$CONF"
  if [[ -f "$RULES.before-urlhaus-$STAMP" ]]; then cp -a "$RULES.before-urlhaus-$STAMP" "$RULES"; else rm -f "$RULES"; fi
  systemctl restart "$SVC" || true
}

# ── remove ──
if [[ "$REMOVE" == "yes" ]]; then
  rm -f "$RULES" /etc/cron.d/seceoknight-urlhaus-update /usr/local/bin/update-seceoknight-urlhaus.sh
  python3 - "$CONF" "$LIST_D" "$LIST_I" <<'PY'
import re, sys
p, *lists = sys.argv[1:]
s = open(p).read()
for l in lists:
    s = re.sub(r"\n?[ \t]*<list>" + re.escape(l) + r"</list>", "", s)
open(p, "w").write(s)
PY
  systemctl restart "$SVC" || { restore; die "The manager did not start. The original files are back."; }
  ok "URLhaus add-on removed (the lists stay in $LISTS, your safe list included)"
  exit 0
fi

# ── 1. the same rule IDs must not exist twice (for example the old hand-made urlhaus_rules.xml) ──
for id in 100702 100703; do
  hit=$(grep -l "id=\"$id\"" "$DIR"/etc/rules/*.xml 2>/dev/null | grep -v "^$RULES$" || true)
  if [[ -n "$hit" ]]; then
    die "Rule $id is already in $hit (the old hand-made URLhaus rules?). Move that file out of $DIR/etc/rules (or remove those rules), then run this again."
  fi
done

# ── 2. files ──
mkdir -p "$LISTS" /usr/local/share/seceoknight-urlhaus
install -m 0644 "$HERE/safe-domains.txt" /usr/local/share/seceoknight-urlhaus/safe-domains.txt
if [[ ! -f "$LISTS/safe-domains-local" ]]; then
  cat > "$LISTS/safe-domains-local" <<'SAFE'
# Your own safe names and IPs: never flagged by the URLhaus rules. One per line.
# "example.com" also covers every name ending in .example.com; "=name" covers only that exact name.
# Add your company domains here. Changes are used at the next update (every 6 hours), or run:
#   sudo /usr/local/bin/update-seceoknight-urlhaus.sh
SAFE
fi
# keep the last good lists; create empty ones so the manager can start before the first download
for f in urlhaus_domains urlhaus_ips; do [[ -f "$LISTS/$f" ]] || : > "$LISTS/$f"; done
chown -R "$OWNER:$OWNER" "$LISTS"; chmod 770 "$LISTS"; chmod 660 "$LISTS"/*
install -m 0660 -o "$OWNER" -g "$OWNER" "$HERE/urlhaus-rules.xml" "$RULES"
ok "Rules installed: $RULES (100702 DNS lookup, 100703 connection)"
if [[ -n "$AUTHKEY" ]]; then
  (umask 077; printf 'URLHAUS_AUTH_KEY=%s\n' "$AUTHKEY" > "$ENV_FILE")
  unset AUTHKEY
  ok "abuse.ch Auth-Key saved in $ENV_FILE (root only)"
else
  ok "Using the abuse.ch Auth-Key in $ENV_FILE"
fi

# ── 3. ossec.conf: register the two lists ──
python3 - "$CONF" "$LIST_D" "$LIST_I" <<'PY'
import sys
p, *lists = sys.argv[1:]
s = open(p).read()
i = s.index("<ruleset>") + len("<ruleset>")
adds = [f"<list>{l}</list>" for l in lists if f"<list>{l}</list>" not in s]
if "<rule_dir>etc/rules</rule_dir>" not in s:
    adds.append("<rule_dir>etc/rules</rule_dir>")
if adds:
    s = s[:i] + "".join(f"\n    {a}" for a in adds) + s[i:]
open(p, "w").write(s)
PY
ok "ossec.conf: lists registered"

ANALYSISD=$(ls "$DIR"/bin/*-analysisd 2>/dev/null | head -1)
if [[ -n "$ANALYSISD" ]] && ! "$ANALYSISD" -t >/tmp/sk-urlhaus-check.log 2>&1; then
  tail -5 /tmp/sk-urlhaus-check.log
  restore; die "The new settings did not pass the manager's check. The original files are back."
fi
ok "Settings checked by the manager"

# ── 4. update script and schedule (every 6 hours) ──
install -m 0755 "$HERE/update-seceoknight-urlhaus.sh" /usr/local/bin/update-seceoknight-urlhaus.sh
cat > /etc/cron.d/seceoknight-urlhaus-update <<CRON
# SeceoKnight: refresh the URLhaus malware site lists every 6 hours
25 */6 * * * root /usr/local/bin/update-seceoknight-urlhaus.sh >> /var/log/seceoknight-urlhaus-update.log 2>&1
CRON
chmod 644 /etc/cron.d/seceoknight-urlhaus-update
ok "Update every 6 hours (log: /var/log/seceoknight-urlhaus-update.log)"

# ── 5. first update (restarts the manager when the lists changed) ──
if ! /usr/local/bin/update-seceoknight-urlhaus.sh 2>&1 | tee -a /var/log/seceoknight-urlhaus-update.log; then
  warn "The first URLhaus download did not finish (see above). The rules are in place and the next update tries again."
fi
systemctl restart "$SVC" || { restore; die "The manager did not start. The original files are back."; }
sleep 3
systemctl is-active --quiet "$SVC" || { restore; die "The manager is not running. The original files are back."; }
ok "Manager running with the URLhaus rules"
echo
echo "Lists now: $(wc -l < "$LISTS/urlhaus_domains") malware domains, $(wc -l < "$LISTS/urlhaus_ips") malware IPs"
echo "Your own safe names: $LISTS/safe-domains-local"
