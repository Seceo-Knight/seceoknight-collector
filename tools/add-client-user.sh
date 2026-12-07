#!/bin/bash
# =============================================================================
# SeceoKnight: make a limited Linux user for a client who asks for one.
# The user has NO sudo and CANNOT read the SeceoKnight code or data folders.
# Run as root:
#   sudo bash add-client-user.sh [username]
# =============================================================================
set -uo pipefail
GREEN='\033[0;32m'; RED='\033[0;31m'; YEL='\033[1;33m'; NC='\033[0m'
ok()   { echo -e "${GREEN}[OK]${NC} $1"; }
warn() { echo -e "${YEL}[!]${NC} $1"; }
err()  { echo -e "${RED}[X] $1${NC}"; }
[[ $EUID -eq 0 ]] || { err "Run as root: sudo bash add-client-user.sh"; exit 1; }

USER_NAME="${1:-}"
[[ -n "$USER_NAME" ]] || read -r -p "Client Linux username (for example client): " USER_NAME
[[ "$USER_NAME" =~ ^[a-z_][a-z0-9_-]*$ ]] || { err "Bad username"; exit 1; }
case "$USER_NAME" in root|skadmin|seceoknight|seceoknight-edge|seceonight) err "Reserved name, pick another"; exit 1;; esac

# ── create the user (no sudo) ────────────────────────────────────────────────
if id "$USER_NAME" >/dev/null 2>&1; then
  warn "User '$USER_NAME' already exists, not recreating"
else
  useradd -m -s /bin/bash "$USER_NAME"
  ok "User '$USER_NAME' created (normal login, no admin rights)"
fi
# never in sudo/admin
deluser "$USER_NAME" sudo  >/dev/null 2>&1 || true
deluser "$USER_NAME" admin >/dev/null 2>&1 || true

echo "Set a password for '$USER_NAME' (this is what you give the client):"
passwd "$USER_NAME"

# their own home is private
chmod 700 /home/"$USER_NAME" 2>/dev/null || true

# ── block access to SeceoKnight code, data and other users' homes ────────────
# The services run as their own accounts (owners), so removing "other" access
# does not affect them. It only shuts this new user (and any other) out.
PROTECT=(
  /opt/seceoknight /opt/seceoknight-siem /opt/seceoknight-edge /opt/seceonight
  /etc/seceoknight /etc/seceoknight-indexer /root
  /var/log/seceoknight-edge /var/ossec
)
for d in "${PROTECT[@]}"; do
  [[ -e "$d" ]] && chmod o-rwx "$d" 2>/dev/null && echo "   locked: $d"
done
# other admin/service home folders stay private too
for h in /home/*; do
  base="$(basename "$h")"
  [[ "$base" == "$USER_NAME" ]] && continue
  chmod 700 "$h" 2>/dev/null || true
done
ok "SeceoKnight code and data folders are not readable by '$USER_NAME'"

echo
echo -e "${GREEN}Done.${NC} Give the client only:"
echo "   Linux username: $USER_NAME"
echo "   Linux password: (the one you just set)"
echo
echo "This user can log in and use the machine, but cannot read the SeceoKnight"
echo "code or data and cannot become admin. Check it yourself:"
echo "   su - $USER_NAME -c 'ls /opt/seceoknight-siem'   # should say Permission denied"
