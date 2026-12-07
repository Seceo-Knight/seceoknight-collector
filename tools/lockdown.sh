#!/bin/bash
# =============================================================================
# SeceoKnight lockdown: harden a deployed machine so a client cannot get a
# shell, reset the admin password, create a new admin, or read the code.
# Run as root, as the LAST step, on the all-in-one, the AI/Edge machine or the
# collector. Safe to run again.
#
#   sudo bash lockdown.sh
#
# It does (each step asks before changing anything important):
#   1. GRUB boot password   no recovery-mode root, no editing boot options
#   2. Lock the root account + no root over SSH
#   3. Keep only the admin account as sudo; list any others to remove
#   4. Brute-force protection for SSH (fail2ban)
#   5. SSH password login off  ONLY when your team's key is already installed
#
# Disk encryption is chosen when Ubuntu is installed (see the deploy guide),
# not here. TEST THIS ON A SNAPSHOT FIRST: a wrong GRUB password can stop a
# machine booting. Every file it changes is backed up next to the original.
# =============================================================================
set -uo pipefail
GREEN='\033[0;32m'; RED='\033[0;31m'; YEL='\033[1;33m'; CY='\033[0;36m'; NC='\033[0m'
ok()   { echo -e "${GREEN}[OK]${NC} $1"; }
warn() { echo -e "${YEL}[!]${NC} $1"; }
err()  { echo -e "${RED}[X] $1${NC}"; }
step() { echo -e "\n${CY}==> $1${NC}"; }
ask()  { local a; read -r -p "$1 [y/N]: " a; [[ "$a" == "y" || "$a" == "Y" ]]; }
[[ $EUID -eq 0 ]] || { err "Run as root: sudo bash lockdown.sh"; exit 1; }
STAMP=$(date +%Y%m%d-%H%M%S)

# Find the admin (service/owner) account: the first non-root user in the sudo group.
ADMIN="$(getent group sudo | awk -F: '{print $4}' | tr ',' '\n' | grep -v '^root$' | head -1)"
if [[ -z "$ADMIN" ]]; then
  read -r -p "Admin account name (your team's Linux user): " ADMIN
fi
id "$ADMIN" >/dev/null 2>&1 || { err "User '$ADMIN' does not exist"; exit 1; }
echo -e "Admin (your team) account: ${GREEN}$ADMIN${NC}"

# ── 1. GRUB boot password ────────────────────────────────────────────────────
step "1. GRUB boot password (blocks recovery-mode root and editing boot options)"
if grep -rqs "password_pbkdf2" /etc/grub.d/ 2>/dev/null; then
  ok "A GRUB password is already set"
elif ! command -v grub-mkpasswd-pbkdf2 >/dev/null; then
  warn "grub-mkpasswd-pbkdf2 not found, skipping GRUB password"
elif ask "Set a GRUB boot password now? (keep it safe, your team only)"; then
  while :; do
    read -rsp "  New GRUB password: " g1; echo
    read -rsp "  Repeat: " g2; echo
    [[ "$g1" == "$g2" && -n "$g1" ]] && break
    warn "They did not match (or were empty), try again"
  done
  HASH="$(printf '%s\n%s\n' "$g1" "$g1" | grub-mkpasswd-pbkdf2 2>/dev/null | awk '/grub.pbkdf2/{print $NF}')"
  unset g1 g2
  if [[ "$HASH" != grub.pbkdf2.* ]]; then err "Could not build the GRUB hash"; exit 1; fi
  cp -a /etc/grub.d/40_custom "/etc/grub.d/40_custom.bak-$STAMP" 2>/dev/null || true
  # superuser for recovery/editing; normal boot stays password-free (--unrestricted below)
  sed -i '/^set superusers=/d;/^password_pbkdf2 /d' /etc/grub.d/40_custom 2>/dev/null || true
  printf '\nset superusers="%s"\npassword_pbkdf2 %s %s\n' "$ADMIN" "$ADMIN" "$HASH" >> /etc/grub.d/40_custom
  # make normal menu entries bootable without the password (so the server still reboots on its own)
  if grep -q 'CLASS="--class gnu-linux --class gnu --class os"' /etc/grub.d/10_linux && \
     ! grep -q 'CLASS="--class gnu-linux --class gnu --class os --unrestricted"' /etc/grub.d/10_linux; then
    cp -a /etc/grub.d/10_linux "/etc/grub.d/10_linux.bak-$STAMP"
    sed -i 's/CLASS="--class gnu-linux --class gnu --class os"/CLASS="--class gnu-linux --class gnu --class os --unrestricted"/' /etc/grub.d/10_linux
  fi
  if update-grub >/tmp/sk-grub.log 2>&1 && grub-script-check /boot/grub/grub.cfg; then
    ok "GRUB password set. Normal boot still works; recovery and editing need the password."
  else
    tail -5 /tmp/sk-grub.log
    cp -a "/etc/grub.d/40_custom.bak-$STAMP" /etc/grub.d/40_custom 2>/dev/null || true
    [[ -f "/etc/grub.d/10_linux.bak-$STAMP" ]] && cp -a "/etc/grub.d/10_linux.bak-$STAMP" /etc/grub.d/10_linux
    update-grub >/dev/null 2>&1 || true
    err "GRUB config check failed, changes rolled back. GRUB password NOT set."
  fi
else
  warn "Skipped the GRUB password"
fi

# ── 2. Lock root + no root over SSH ──────────────────────────────────────────
step "2. Lock the root account and block root over SSH"
passwd -l root >/dev/null 2>&1 && ok "root password locked (no direct root login)" || warn "could not lock root"
SSHD=/etc/ssh/sshd_config.d/00-seceoknight-lockdown.conf
mkdir -p /etc/ssh/sshd_config.d
{
  echo "# SeceoKnight lockdown $STAMP"
  echo "PermitRootLogin no"
} > "$SSHD"
ok "Root login over SSH disabled"

# ── 3. Only the admin may use sudo ───────────────────────────────────────────
step "3. Keep only '$ADMIN' as an administrator"
OTHERS="$(getent group sudo | awk -F: '{print $4}' | tr ',' '\n' | grep -v -e '^root$' -e "^${ADMIN}$" | grep -v '^$' || true)"
if [[ -n "$OTHERS" ]]; then
  echo "Other accounts that currently have admin (sudo) rights:"; echo "$OTHERS" | sed 's/^/   /'
  if ask "Remove admin rights from those accounts?"; then
    while read -r u; do [[ -n "$u" ]] && deluser "$u" sudo >/dev/null 2>&1 && ok "removed sudo from $u"; done <<< "$OTHERS"
  else
    warn "Left other admins in place"
  fi
else
  ok "'$ADMIN' is the only administrator"
fi

# ── 4. Brute-force protection for SSH ────────────────────────────────────────
step "4. Brute-force protection (fail2ban)"
if command -v fail2ban-server >/dev/null; then
  ok "fail2ban already installed"
else
  if DEBIAN_FRONTEND=noninteractive apt-get install -y -qq fail2ban >/dev/null 2>&1; then ok "fail2ban installed"
  else warn "could not install fail2ban (needs internet); skipping"; fi
fi
if [[ -d /etc/fail2ban ]]; then
  cat > /etc/fail2ban/jail.d/seceoknight.conf <<JAIL
[sshd]
enabled = true
maxretry = 5
bantime = 1h
findtime = 10m
JAIL
  systemctl enable --now fail2ban >/dev/null 2>&1 || true
  ok "SSH: 5 wrong passwords = blocked for 1 hour"
fi

# ── 5. SSH password login off (only when a key is already there) ─────────────
step "5. Turn off SSH password login"
KEYS="$(ls /home/"$ADMIN"/.ssh/authorized_keys 2>/dev/null; ls /root/.ssh/authorized_keys 2>/dev/null)"
if [[ -n "$KEYS" ]] && [[ -s "/home/$ADMIN/.ssh/authorized_keys" ]]; then
  if ask "Your team's SSH key is installed for $ADMIN. Turn OFF password logins over SSH now?"; then
    echo "PasswordAuthentication no" >> "$SSHD"
    echo "KbdInteractiveAuthentication no" >> "$SSHD"
    ok "Password logins over SSH turned off (key only)"
  else
    warn "Left password logins on"
  fi
else
  warn "No SSH key found for $ADMIN yet. Password login LEFT ON so you are not locked out."
  warn "Make your team's key, put it in /home/$ADMIN/.ssh/authorized_keys, test it, then run this again."
fi

if sshd -t 2>/tmp/sk-sshd.log; then systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true; ok "SSH settings applied"
else err "sshd config test failed, NOT reloaded:"; cat /tmp/sk-sshd.log; rm -f "$SSHD"; fi

echo
echo -e "${GREEN}Lockdown finished.${NC} Remember (store safely, your team only):"
echo "  - the GRUB boot password (if you set one)"
echo "  - the $ADMIN account password and, once made, its SSH key"
echo "  - the disk encryption passphrase (set at Ubuntu install time)"
echo "The client uses only the SIEM website login, never a Linux login."
