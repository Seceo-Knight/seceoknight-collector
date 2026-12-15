#!/bin/bash
# SeceoKnight base tuning for the collector. Run on every new client, safe to run again:
#
#   sudo bash addons/base-tuning/install-base-tuning.sh
#
# 1. SOAR ransomware rule 100650 (etc/rules/seceoknight_soar_rules.xml, the same file the SOAR forwarder uses)
# 2. Tuning rules (etc/rules/seceoknight-tuning.xml): 100830 registry mtime-only noise, 100961 svchost false positive;
#    Sysmon rule 255000 PowerShell started (etc/rules/seceoknight-sysmon.xml); every Windows agent is told
#    (shared agent.conf) to send the Sysmon and Defender logs, nothing to set on each PC
# 3. New levels for default rules listed in addons/base-tuning/levels.conf (every client) and
#    etc/seceoknight-levels.conf (this client only), e.g. 81606/81626 FortiGate logins and 5712/5763 SSH
#    brute force at 12. Done as "overwrite" copies in etc/rules/seceoknight-levels.xml,
#    never by editing the default ruleset, so an upgrade does not undo it.
# 4. Agent version patch: the manager API also accepts agents that report "SeceoKnight v..."
#    (needed for SOAR / active response on such agents). Backup kept as utils.py.bak-seceoknight.
# Everything is checked by the manager before it restarts; if something is refused, the old files are put back.
set -euo pipefail
trap 'echo -e "\033[0;31m[✗] Stopped unexpectedly at line $LINENO (nothing after that was done). Send this line to SeceoKnight.\033[0m"' ERR
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GREEN='\033[0;32m'; RED='\033[0;31m'; YEL='\033[1;33m'; NC='\033[0m'
ok()   { echo -e "${GREEN}[✓]${NC} $1"; }
warn() { echo -e "${YEL}[!]${NC} $1"; }
die()  { echo -e "${RED}[✗] $1${NC}"; exit 1; }
[[ $EUID -eq 0 ]] || die "Run it as root (sudo -i)"

# rules with a new level: addons/base-tuning/levels.conf (every client) plus, if present,
# etc/seceoknight-levels.conf on this machine (this client only). Format per line: <rule id> <level>

if [[ -f /opt/seceoknight/etc/ossec.conf ]]; then
  DIR=/opt/seceoknight; OWNER=seceoknight; SVC=seceoknight-manager
elif [[ -f /var/ossec/etc/ossec.conf ]]; then
  DIR=/var/ossec; OWNER=wazuh; SVC=wazuh-manager
else
  die "No SeceoKnight manager found (install the collector first)"
fi
RD=$DIR/etc/rules
LOCAL_LEVELS=$DIR/etc/seceoknight-levels.conf
LEVEL_FILES=("$HERE/levels.conf"); [[ -f "$LOCAL_LEVELS" ]] && LEVEL_FILES+=("$LOCAL_LEVELS")
PAIRS=$(cat "${LEVEL_FILES[@]}" 2>/dev/null | sed 's/#.*//' | awk 'NF>=2 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ && $2 <= 15 {print $1":"$2}' | tr '\n' ' ' || true)
SOAR=$RD/seceoknight_soar_rules.xml; TUNE=$RD/seceoknight-tuning.xml; LEVELS=$RD/seceoknight-levels.xml; SYSMON=$RD/seceoknight-sysmon.xml
ACONF=$DIR/etc/shared/default/agent.conf
ok "Manager: $DIR ($SVC)"

STAMP=$(date +%Y%m%d-%H%M%S)
BK=/root/seceoknight-base-tuning-backup-$STAMP; mkdir -p "$BK"
for f in "$SOAR" "$TUNE" "$LEVELS" "$SYSMON" "$ACONF"; do [[ -f "$f" ]] && cp -a "$f" "$BK/" || true; done
restore() {
  for f in "$SOAR" "$TUNE" "$LEVELS" "$SYSMON"; do
    if [[ -f "$BK/$(basename "$f")" ]]; then cp -a "$BK/$(basename "$f")" "$f"; else rm -f "$f"; fi
  done
  [[ -f "$BK/agent.conf" ]] && cp -a "$BK/agent.conf" "$ACONF" || true
  systemctl restart "$SVC" || true
}

# a rule ID may exist only once: our IDs must not be in the client's other rule files
for id in 100650 100830 100961 255000; do
  other=$(grep -l "id=\"$id\"" "$RD"/*.xml 2>/dev/null | grep -v -e "$SOAR" -e "$TUNE" -e "$LEVELS" -e "$SYSMON" || true)
  [[ -z "$other" ]] || die "Rule $id is already in $other (an old hand-made copy?). Remove it there, then run this again."
done

# ── 1 + 2. SOAR rule and tuning rules ─────────────────────────────────────────
install -m 0660 -o "$OWNER" -g "$OWNER" "$HERE/seceoknight_soar_rules.xml" "$SOAR"
install -m 0660 -o "$OWNER" -g "$OWNER" "$HERE/seceoknight-tuning-rules.xml" "$TUNE"
install -m 0660 -o "$OWNER" -g "$OWNER" "$HERE/seceoknight-sysmon-rules.xml" "$SYSMON"
ok "Rules: 100650 (ransomware, SOAR), 100830 (registry noise), 100961 (svchost false positive), 255000 (Sysmon: PowerShell)"

# ── Windows agents: send the Sysmon and Defender logs (central, shared agent.conf, group "default") ──
if [[ -d "$DIR/etc/shared/default" ]]; then
  [[ -f "$ACONF" ]] || { printf '<agent_config>\n</agent_config>\n' > "$ACONF"; chown "$OWNER:$OWNER" "$ACONF"; chmod 660 "$ACONF"; }
  NEED=""
  for CH in "Microsoft-Windows-Sysmon/Operational" "Microsoft-Windows-Windows Defender/Operational"; do
    grep -qF "<location>$CH</location>" "$ACONF" || NEED="$NEED
  <localfile>
    <location>$CH</location>
    <log_format>eventchannel</log_format>
  </localfile>"
  done
  if [[ -n "$NEED" ]]; then
    printf '\n<!-- SeceoKnight base tuning: Windows logs (Sysmon, Defender) -->\n<agent_config os="Windows">%s\n</agent_config>\n' "$NEED" >> "$ACONF"
    VERIFY=$(ls "$DIR"/bin/*verify-agent-conf* 2>/dev/null | head -1 || true)
    if [[ -n "$VERIFY" ]] && ! "$VERIFY" -f "$ACONF" >/tmp/sk-base-agentconf.log 2>&1; then
      tail -3 /tmp/sk-base-agentconf.log; cp -a "$BK/agent.conf" "$ACONF" 2>/dev/null || true
      warn "Windows agent settings not accepted, nothing changed there"
    else
      ok "Windows agents will send the Sysmon and Defender logs (they pick it up within ~10 minutes)"
    fi
  else
    ok "Windows agents already send the Sysmon and Defender logs"
  fi
fi

# ── 3. higher levels as overwrite copies of the default rules ────────────────
python3 - "$DIR/ruleset/rules" "$LEVELS" $PAIRS <<'PY'
import glob, re, sys
src, out = sys.argv[1], sys.argv[2]
wanted = {}
for pair in sys.argv[3:]:
    rid, lvl = pair.split(":")
    wanted[rid] = lvl          # a later line (this client's file) wins
ids = list(wanted)
blocks, missing = [], []
files = sorted(glob.glob(src + "/*.xml"))
for rid in ids:
    hit = None
    for f in files:
        s = open(f, errors="replace").read()
        m = re.search(r'<rule\s+id="%s"[^>]*>.*?</rule>' % re.escape(rid), s, flags=re.S)
        if m:
            groups = re.findall(r'<group\s+name="([^"]*)"', s[:m.start()])
            hit = (m.group(0), groups[-1] if groups else "local,", f)
            break
    if not hit:
        missing.append(rid); continue
    rule, group, f = hit
    head = re.match(r"<rule\s[^>]*>", rule).group(0)
    level = wanted[rid]
    new_head = re.sub(r'level="\d+"', f'level="{level}"', head)
    if "overwrite=" not in new_head:
        new_head = new_head[:-1] + ' overwrite="yes">'
    rule = new_head + rule[len(head):]
    blocks.append(f'<!-- rule {rid} from {f.split("/")[-1]}, level raised to {level} -->\n<group name="{group}">\n  {rule}\n</group>\n')
with open(out, "w") as fh:
    fh.write("<!-- SeceoKnight: default rules with a higher level (made by install-base-tuning.sh, do not edit by hand) -->\n\n")
    fh.write("\n".join(blocks))
print("levels set:", " ".join(f"{i}->{wanted[i]}" for i in ids if i not in missing))
if missing:
    print("not found", " ".join(missing))
PY
chown "$OWNER:$OWNER" "$LEVELS"; chmod 660 "$LEVELS"
ok "Rule levels set (list: addons/base-tuning/levels.conf${PAIRS:+, plus $LOCAL_LEVELS if present}); copies in $LEVELS"

# owner and permissions of every rule, decoder and list file (files made by hand as root are fixed too)
for d in "$RD" "$DIR/etc/decoders" "$DIR/etc/lists" "$DIR/etc/shared/default"; do
  [[ -d "$d" ]] || continue
  find "$d" -maxdepth 1 -type f ! -name '*.bak*' ! -name '*.before-*' -exec chown "$OWNER:$OWNER" {} + -exec chmod 660 {} + 2>/dev/null || true
done
ok "Permissions: rule, decoder, list and agent.conf files owned by $OWNER, mode 660"

# built-in rule texts say SeceoKnight, also after a manager upgrade (runs at every manager start)
install -m 0755 "$HERE/seceoknight-rule-texts.sh" /usr/local/sbin/seceoknight-rule-texts
mkdir -p "/etc/systemd/system/$SVC.service.d"
cat > "/etc/systemd/system/$SVC.service.d/10-seceoknight-rule-texts.conf" <<UNIT
[Service]
ExecStartPre=-/usr/local/sbin/seceoknight-rule-texts
UNIT
systemctl daemon-reload
/usr/local/sbin/seceoknight-rule-texts >/dev/null
ok "Built-in rule texts show SeceoKnight (checked again at every manager start)"

# check all rules with the manager before restarting
ANALYSISD=$(ls "$DIR"/bin/*-analysisd 2>/dev/null | head -1 || true)
if [[ -n "$ANALYSISD" ]] && ! "$ANALYSISD" -t >/tmp/sk-base-tuning-check.log 2>&1; then
  tail -5 /tmp/sk-base-tuning-check.log
  restore; die "The manager did not accept the rules. The old files are back."
fi
ok "Rules checked by the manager"

# ── 4. agent version patch (API accepts "SeceoKnight v..." agents) ───────────
UTILS=$(ls "$DIR"/framework/python/lib/python3*/site-packages/*/core/utils.py 2>/dev/null | head -1 || true)
if [[ -z "$UTILS" ]]; then
  warn "Manager API utils.py not found: version patch skipped"
elif grep -q 'SeceoKnight )' "$UTILS"; then
  ok "Agent version patch already in place"
elif grep -q 'pattern = r"(?:Wazuh )?v?(' "$UTILS"; then
  [[ -f "$UTILS.bak-seceoknight" ]] || cp -p "$UTILS" "$UTILS.bak-seceoknight"
  sed -i 's/pattern = r"(?:Wazuh )?v?(/pattern = r"(?:Wazuh |SeceoKnight )?v?(/' "$UTILS"
  ok "Agent version patch applied (backup: $UTILS.bak-seceoknight)"
else
  ok "Agent version check needs no patch on this manager"
fi

systemctl restart "$SVC" || { restore; die "The manager did not start. The old files are back."; }
sleep 10
systemctl is-active --quiet "$SVC" || { restore; die "The manager is not running. The old files are back."; }
ok "Manager running with the SeceoKnight base tuning"
echo "Backup of the previous files: $BK"
