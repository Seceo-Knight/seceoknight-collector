#!/bin/bash
# SeceoKnight URLhaus add-on: list update.
# Installed as /usr/local/bin/update-seceoknight-urlhaus.sh and run by /etc/cron.d/seceoknight-urlhaus-update.
#
# Builds, from the URLhaus export (links that are online now; needs a free abuse.ch Auth-Key,
# saved by the installer in /etc/seceoknight-urlhaus.env):
#   <manager>/etc/lists/urlhaus/urlhaus_domains   malware domains ("domain:urlhaus" per line)
#   <manager>/etc/lists/urlhaus/urlhaus_ips       malware IPs     ("ip:urlhaus" per line)
# Never listed:
#   /usr/local/share/seceoknight-urlhaus/safe-domains.txt  shared platforms (GitHub, Google Drive, ...)
#   <manager>/etc/lists/urlhaus/safe-domains-local         your own safe names and IPs, one per line
# If the download fails or looks wrong, the current lists stay as they are.
# The manager is restarted only when a list really changed.
set -uo pipefail

# abuse.ch exports: the Auth-Key is part of the link (the old /downloads/ links answer 410 Gone)
EXPORT_BASE="https://urlhaus-api.abuse.ch/v2/files/exports"
FEED_ONLINE="urls_online.txt"   # links online now
FEED_RECENT="recent.csv"        # fallback: links added in the last 30 days (offline ones are skipped)
MIN_ENTRIES="${MIN_ENTRIES:-20}"
SAFE_BUILTIN=/usr/local/share/seceoknight-urlhaus/safe-domains.txt
ENV_FILE=/etc/seceoknight-urlhaus.env

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"; }

if [[ -f /opt/seceoknight/etc/ossec.conf ]]; then
  DIR=/opt/seceoknight; OWNER=seceoknight; SVC=seceoknight-manager
elif [[ -f /var/ossec/etc/ossec.conf ]]; then
  DIR=/var/ossec; OWNER=wazuh; SVC=wazuh-manager
else
  log "No SeceoKnight manager found"; exit 1
fi
LISTS=$DIR/etc/lists/urlhaus
mkdir -p "$LISTS"
touch "$LISTS/safe-domains-local"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

# abuse.ch Auth-Key (free, https://auth.abuse.ch)
K=""
[[ -f "$ENV_FILE" ]] && K=$(sed -n 's/^URLHAUS_AUTH_KEY=//p' "$ENV_FILE" | head -1)
if [[ -z "$K" ]]; then
  log "No abuse.ch Auth-Key in $ENV_FILE: run the installer again, it asks for the key"; exit 1
fi

fetch() {
  local code
  # the link is given to curl on stdin, so the key never shows in the process list
  code=$(printf 'url = "%s/%s/%s"\n' "$EXPORT_BASE" "$K" "$1" | \
         curl -sS -L --max-time 180 --retry 2 -K - -o "$TMP/raw.txt" -w '%{http_code}' 2>"$TMP/curl.err") || code="000"
  if [[ "$code" == "200" ]] && grep -qE 'https?://' "$TMP/raw.txt"; then return 0; fi
  log "Download of $1 failed (HTTP $code) $(sed "s/$K/KEY/g" "$TMP/curl.err" | head -c 200)"
  case "$code" in
    401|403) log "abuse.ch did not accept the Auth-Key: check it at https://auth.abuse.ch and run the installer again" ;;
    429)     log "abuse.ch daily download limit reached, the next update tries again" ;;
  esac
  return 1
}

log "Downloading the URLhaus export"
if fetch "$FEED_ONLINE"; then
  log "Export: links online now"
elif fetch "$FEED_RECENT"; then
  log "Export: links added in the last 30 days (offline ones skipped), the online-only file was not available"
else
  log "Keeping the current lists"; exit 1
fi

python3 - "$TMP/raw.txt" "$SAFE_BUILTIN" "$LISTS/safe-domains-local" "$TMP/domains" "$TMP/ips" <<'PY'
import csv, ipaddress, sys
from urllib.parse import urlsplit
raw, safe_builtin, safe_local, out_d, out_i = sys.argv[1:6]

def read_safe(path):
    suffix, exact = set(), set()
    try:
        for line in open(path, encoding="utf-8", errors="ignore"):
            s = line.split("#", 1)[0].strip().lower().rstrip(":").rstrip(".")
            if not s:
                continue
            if s.startswith("="):
                exact.add(s[1:])
            else:
                suffix.add(s.lstrip("*."))
    except FileNotFoundError:
        pass
    return suffix, exact

s1, e1 = read_safe(safe_builtin)
s2, e2 = read_safe(safe_local)
suffix, exact = s1 | s2, e1 | e2

def is_safe(host):
    if host in exact or host in suffix:
        return True
    parts = host.split(".")
    return any(".".join(parts[i:]) in suffix for i in range(1, len(parts)))

def links(path):
    """Plain text (one link per line) or CSV (id,dateadded,url,url_status,...): the malware link
    of each row, offline rows skipped. The urlhaus.abuse.ch reference link in the CSV is not used."""
    for line in open(path, encoding="utf-8", errors="ignore"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith(("http://", "https://")):
            yield line
            continue
        try:
            row = next(csv.reader([line]))
        except Exception:
            continue
        if any(f.strip().lower() == "offline" for f in row):
            continue
        for f in row:
            if f.lower().startswith(("http://", "https://")):
                yield f.strip()
                break

domains, ips, skipped = set(), set(), set()
for line in links(raw):
    try:
        host = (urlsplit(line).hostname or "").strip().lower().rstrip(".")
    except ValueError:
        continue
    if not host or ":" in host or " " in host:
        continue
    try:
        ip = ipaddress.ip_address(host)
        if ip.version != 4 or not ip.is_global:
            continue
        (skipped if is_safe(host) else ips).add(host)
        continue
    except ValueError:
        pass
    if "." not in host:
        continue
    (skipped if is_safe(host) else domains).add(host)

with open(out_d, "w") as f:
    for d in sorted(domains):
        f.write(f"{d}:urlhaus\n")
with open(out_i, "w") as f:
    for i in sorted(ips, key=lambda s: tuple(int(x) for x in s.split("."))):
        f.write(f"{i}:urlhaus\n")
print(f"{len(domains)} domains, {len(ips)} IPs, {len(skipped)} skipped as safe"
      + (": " + ", ".join(sorted(skipped)[:15]) + (" ..." if len(skipped) > 15 else "") if skipped else ""))
PY
RC=$?
[[ $RC -eq 0 && -s "$TMP/domains" ]] || { log "Could not build the lists, keeping the current ones"; exit 1; }

TOTAL=$(( $(wc -l < "$TMP/domains") + $(wc -l < "$TMP/ips") ))
if (( TOTAL < MIN_ENTRIES )); then
  log "Only $TOTAL entries, that looks wrong: keeping the current lists"; exit 1
fi

CHANGED=no
for f in urlhaus_domains urlhaus_ips; do
  src="$TMP/${f#urlhaus_}"
  if [[ -f "$LISTS/$f" ]] && cmp -s "$src" "$LISTS/$f"; then continue; fi
  install -m 0660 -o "$OWNER" -g "$OWNER" "$src" "$LISTS/$f.new" && mv -f "$LISTS/$f.new" "$LISTS/$f"
  CHANGED=yes
done
chown "$OWNER:$OWNER" "$LISTS" "$LISTS/safe-domains-local"; chmod 770 "$LISTS"; chmod 660 "$LISTS/safe-domains-local"
log "Lists: $(wc -l < "$LISTS/urlhaus_domains") domains, $(wc -l < "$LISTS/urlhaus_ips") IPs"

if [[ "$CHANGED" == "yes" ]]; then
  log "Restarting $SVC to load the new lists"
  systemctl restart "$SVC" || { log "The manager did not restart"; exit 1; }
else
  log "Lists unchanged, no restart needed"
fi
log "Done"
