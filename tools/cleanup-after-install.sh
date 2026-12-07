#!/bin/bash
# SeceoKnight: remove the install files after deployment (last step on every machine).
#
#   sudo bash cleanup-after-install.sh          (asks before deleting)
#   sudo bash cleanup-after-install.sh --yes    (no question)
#
# Deletes only what was downloaded for the install:
#   - manager and indexer packages (/root/seceoknight-pkgs), agent packages (/root/sk-agent)
#   - the SIEM package (seceoknight-protected-*.tar.gz)
#   - copies of the SeceoKnight GitHub repos (collector, Edge Defence, AI), wherever they were cloned
#     under /root or /home
#   - a saved GitHub login, if there is one
# The installed SeceoKnight software (/opt/..., /etc/..., services) is NOT touched and keeps running.
# When a repo is needed again later (add-ons, updates), clone it again as in the install guide.
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "Run it as root (sudo -i)"; exit 1; }
YES=0; [[ "${1:-}" == "--yes" ]] && YES=1

ITEMS=()
add() { [[ -e "$1" ]] && ITEMS+=("$1"); }

add /root/seceoknight-pkgs
add /root/sk-agent
shopt -s nullglob
for f in /tmp/seceoknight-protected-*.tar.gz* /root/seceoknight-protected-*.tar.gz* /home/*/seceoknight-protected-*.tar.gz* \
         /root/Downloads/seceoknight-protected-*.tar.gz* /home/*/Downloads/seceoknight-protected-*.tar.gz*; do
  add "$f"
done
# git copies of SeceoKnight repos (never anything under /opt, where the software runs)
while IFS= read -r g; do
  d="$(dirname "$g")"
  url="$(git -C "$d" config --get remote.origin.url 2>/dev/null || true)"
  if echo "$url" | grep -qi "seceo-\?knight"; then add "$d"; fi
done < <(find /root /home -maxdepth 4 -type d -name .git 2>/dev/null)
# saved GitHub logins (the install guide uses a token only for the session, but just in case)
for f in /root/.config/gh /home/*/.config/gh /root/.git-credentials /home/*/.git-credentials; do add "$f"; done
shopt -u nullglob

if [[ ${#ITEMS[@]} -eq 0 ]]; then
  echo "[✓] Nothing to clean up: no install files left on this machine."
  exit 0
fi

echo "These install files will be deleted (the installed software keeps running):"
for i in "${ITEMS[@]}"; do echo "   $i   ($(du -sh "$i" 2>/dev/null | cut -f1))"; done
if [[ $YES -ne 1 ]]; then
  read -r -p "Delete them now? Type yes: " ans
  [[ "$ans" == "yes" ]] || { echo "Nothing deleted."; exit 0; }
fi
cd /
for i in "${ITEMS[@]}"; do rm -rf -- "$i" && echo "[✓] Deleted $i"; done
history -c 2>/dev/null || true
echo
echo "[✓] Clean. Installed SeceoKnight services:"
systemctl list-units --type=service --state=running --no-legend 2>/dev/null | awk '{print $1}' \
  | grep -Ei "seceo|seceonight|filebeat|nginx|ollama" | sed 's/^/   /'
