#!/bin/bash
# SeceoKnight Threat Intelligence: daily AbuseIPDB update.
# Installed as /usr/local/bin/update-seceoknight-abuseipdb.sh and run by /etc/cron.d/seceoknight-abuseipdb-update.
#
# Builds:
#   <manager>/etc/lists/abuseipdb_blacklist   the list the rules use ("ip:" per line, IPv4 only)
#   /var/www/seceoknight-feed/blocked_ips.txt  the FortiGate feed (one IP per line, at most FEED_MAX)
# from:
#   the AbuseIPDB blacklist (IPs seen in the last KEEP_DAYS days are kept)
#   <manager>/etc/lists/abuseipdb-local       your own IPs to flag, one per line ("1.2.3.4" or "1.2.3.4:")
#   <manager>/etc/lists/ip-allowlist          IPs that are never flagged or blocked
# If the download fails, the current lists stay as they are.
set -uo pipefail

KEEP_DAYS="${KEEP_DAYS:-30}"
FEED_MAX="${FEED_MAX:-10000}"
CONFIDENCE="${CONFIDENCE:-100}"
ENV_FILE=/etc/seceoknight-abuseipdb.env
STATE_DIR=/var/lib/seceoknight-threat-intel
FEED_DIR=/var/www/seceoknight-feed

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"; }

if [[ -f /opt/seceoknight/etc/ossec.conf ]]; then
  DIR=/opt/seceoknight; OWNER=seceoknight; SVC=seceoknight-manager
elif [[ -f /var/ossec/etc/ossec.conf ]]; then
  DIR=/var/ossec; OWNER=wazuh; SVC=wazuh-manager
else
  log "No SeceoKnight manager found"; exit 1
fi
LISTS=$DIR/etc/lists
KEY=""
[[ -f "$ENV_FILE" ]] && KEY=$(sed -n 's/^ABUSEIPDB_KEY=//p' "$ENV_FILE" | head -1)

mkdir -p "$STATE_DIR"; chmod 700 "$STATE_DIR"
touch "$STATE_DIR/seen.tsv" "$LISTS/abuseipdb-local" "$LISTS/ip-allowlist"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

if [[ -n "$KEY" ]]; then
  log "Downloading the AbuseIPDB blacklist (confidence ${CONFIDENCE})"
  CODE=$(curl -sS --max-time 120 -o "$TMP/feed.json" -w '%{http_code}' -G \
    "https://api.abuseipdb.com/api/v2/blacklist" \
    --data-urlencode "confidenceMinimum=${CONFIDENCE}" --data-urlencode "limit=10000" --data-urlencode "ipVersion=4" \
    -H "Key: ${KEY}" -H "Accept: application/json") || CODE=000
  if [[ "$CODE" != "200" ]]; then
    log "Download failed (HTTP $CODE). The current lists stay as they are."
    [[ -s "$TMP/feed.json" ]] && head -c 300 "$TMP/feed.json" && echo
    exit 1
  fi
else
  log "No AbuseIPDB key in $ENV_FILE: only your own IPs (abuseipdb-local) are used"
  echo '{"data":[]}' > "$TMP/feed.json"
fi

python3 - "$TMP/feed.json" "$STATE_DIR/seen.tsv" "$LISTS/abuseipdb-local" "$LISTS/ip-allowlist" \
         "$TMP/list" "$TMP/feed.txt" "$KEEP_DAYS" "$FEED_MAX" <<'PY' || { log "Could not build the lists"; exit 1; }
import ipaddress, json, sys, time
feed, seen_p, local_p, allow_p, out_list, out_feed, keep_days, feed_max = sys.argv[1:9]
now = int(time.time()); keep = int(keep_days) * 86400

def ipv4(s):
    s = s.strip().split(":")[0].strip()
    try:
        a = ipaddress.IPv4Address(s)
    except ValueError:
        return None
    return None if (a.is_private or a.is_loopback or a.is_multicast or a.is_reserved or a.is_unspecified) else str(a)

def read_ips(p):
    out = set()
    for line in open(p, errors="ignore"):
        if line.strip() and not line.lstrip().startswith("#"):
            ip = ipv4(line)
            if ip: out.add(ip)
    return out

seen = {}
for line in open(seen_p):
    parts = line.split()
    if len(parts) == 2 and parts[1].isdigit():
        seen[parts[0]] = int(parts[1])
data = json.load(open(feed)).get("data", [])
new = 0
for row in data:
    ip = ipv4(str(row.get("ipAddress", "")))
    if ip:
        if ip not in seen: new += 1
        seen[ip] = now
seen = {ip: t for ip, t in seen.items() if now - t <= keep}
with open(seen_p, "w") as f:
    for ip, t in sorted(seen.items()):
        f.write(f"{ip}\t{t}\n")

allow = read_ips(allow_p)
local = read_ips(local_p) - allow
feed_ips = {ip: t for ip, t in seen.items() if ip not in allow}
all_ips = sorted(set(feed_ips) | local, key=lambda s: tuple(int(x) for x in s.split(".")))
with open(out_list, "w") as f:
    for ip in all_ips:
        f.write(f"{ip}:\n")
# FortiGate feed: your own IPs first, then the most recently reported ones
ordered = sorted(local) + [ip for ip, _ in sorted(feed_ips.items(), key=lambda x: -x[1]) if ip not in local]
with open(out_feed, "w") as f:
    for ip in ordered[: int(feed_max)]:
        f.write(ip + "\n")
print(f"feed rows {len(data)}, new {new}, kept {len(feed_ips)}, own {len(local)}, allowlisted {len(allow)}, in list {len(all_ips)}")
PY
log "Built: $(wc -l < "$TMP/list") IPs in the rule list"

# FortiGate feed file (only if the feed was set up by the installer)
if [[ -d "$FEED_DIR" ]]; then
  install -m 0644 "$TMP/feed.txt" "$FEED_DIR/blocked_ips.txt.new" && mv -f "$FEED_DIR/blocked_ips.txt.new" "$FEED_DIR/blocked_ips.txt"
  log "FortiGate feed: $(wc -l < "$FEED_DIR/blocked_ips.txt") IPs in $FEED_DIR/blocked_ips.txt"
fi

# Rule list: replace and restart the manager only when it changed
if [[ -f "$LISTS/abuseipdb_blacklist" ]] && cmp -s "$TMP/list" "$LISTS/abuseipdb_blacklist"; then
  log "Rule list unchanged, no restart needed"
else
  install -m 0660 -o "$OWNER" -g "$OWNER" "$TMP/list" "$LISTS/abuseipdb_blacklist.new"
  mv -f "$LISTS/abuseipdb_blacklist.new" "$LISTS/abuseipdb_blacklist"
  for f in abuseipdb-local ip-allowlist; do chown "$OWNER:$OWNER" "$LISTS/$f"; chmod 660 "$LISTS/$f"; done
  log "Restarting $SVC to load the new list"
  systemctl restart "$SVC" || { log "The manager did not restart"; exit 1; }
fi
log "Done"
