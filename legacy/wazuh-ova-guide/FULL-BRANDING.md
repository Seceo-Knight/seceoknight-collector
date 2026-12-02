# SECEOKNIGHT COLLECTOR: FULL BRANDING GUIDE (PART 2)

Do these steps after the main README.md. Run everything as root (`sudo -i`).
Take a VM checkpoint/snapshot before you start, so you can go back if something breaks.

---

## PART A: FIXES FOR THE CURRENT README

### A1. Service descriptions (the old command does not work)

`systemctl set-property ... Description=` fails, because set-property only changes CPU/memory limits.
Use a drop-in file instead:

```
for s in wazuh-manager:"SeceoKnight Log Collector Engine" wazuh-indexer:"SeceoKnight Data Index Service" filebeat:"SeceoKnight Log Shipper Service"; do
  unit="${s%%:*}"; desc="${s#*:}"
  mkdir -p /etc/systemd/system/$unit.service.d
  printf '[Unit]\nDescription=%s\n' "$desc" > /etc/systemd/system/$unit.service.d/10-seceoknight.conf
done
systemctl daemon-reload
```
VERIFY (the text after the dash should now say SeceoKnight)
```
systemctl status wazuh-manager | head -1
```

### A2. Service symlinks (point them at the real file)

The real unit files are in `/usr/lib/systemd/system/`, not `/etc/systemd/system/`, so the old symlinks may point to nothing.
```
ln -sf /usr/lib/systemd/system/wazuh-manager.service /etc/systemd/system/seceoknight-manager.service
ln -sf /usr/lib/systemd/system/wazuh-indexer.service /etc/systemd/system/seceoknight-indexer.service
ln -sf /usr/lib/systemd/system/filebeat.service      /etc/systemd/system/seceoknight-logshipper.service
systemctl daemon-reload
```
VERIFY
```
systemctl status seceoknight-manager | head -3
```

### A3. Banner shows two times

The banner is in both `/usr/lib/motd.d/40-wazuh-banner` and `/etc/motd`, so SSH login prints it twice.
Keep only `/etc/motd` and remove the file that has "wazuh" in its name:
```
rm -f /usr/lib/motd.d/40-wazuh-banner
```

### A4. Boot image (file name did not match, and GRUB was in text mode)

1. Copy the file `seceoknight.png` (1024x768 version, in this folder) to the server with WinSCP into `/root/`, then:
```
cp /root/seceoknight.png /boot/grub2/seceoknight.png
```
2. Open the GRUB settings:
```
nano /etc/default/grub
```
Make sure these lines exist (change them if they are already there, add them if not):
```
GRUB_TIMEOUT=5
GRUB_TERMINAL_OUTPUT="gfxterm"
GRUB_GFXMODE=1024x768
GRUB_BACKGROUND="/boot/grub2/seceoknight.png"
```
If there is a line `GRUB_TERMINAL="serial console"` or `GRUB_TERMINAL=...`, put `#` in front of it.

3. Rename the boot menu entry from "Amazon Linux" to SeceoKnight:
```
sed -i 's/^title .*/title SeceoKnight Collector/' /boot/loader/entries/*.conf
```
4. Rebuild GRUB:
```
grub2-mkconfig -o /boot/grub2/grub.cfg
```

---

## PART B: REMAINING PLACES THAT STILL SHOW "WAZUH"

### B1. Old hostname in hosts file
```
sed -i 's/wazuh-server/sec-collector/g' /etc/hosts
```

### B2. SSH pre-login banner (shown before password)
```
cp /etc/issue /etc/issue.net
sed -i 's|^#\?Banner .*|Banner /etc/issue.net|' /etc/ssh/sshd_config
grep -q '^Banner' /etc/ssh/sshd_config || echo 'Banner /etc/issue.net' >> /etc/ssh/sshd_config
systemctl restart sshd
```

### B3. Fully lock the default wazuh-user
nologin blocks the shell, this also locks the password:
```
passwd -l wazuh-user
```

### B4. Remove the Wazuh dashboard completely
Your SIEM UI is the dashboard, so the Wazuh web page on port 443 is not needed. Removing it is cleaner than only disabling it.
```
systemctl stop wazuh-dashboard
yum remove -y wazuh-dashboard
```

### B5. Stop Wazuh upgrades from the internet
An upgrade would undo branding and your SeceoKnight agent version patch.
```
sed -i 's/^enabled=1/enabled=0/' /etc/yum.repos.d/wazuh.repo
```

### B6. Branded folder shortcuts
So you and clients can use SeceoKnight paths (the real folders stay the same):
```
ln -sfn /var/ossec /opt/seceoknight
ln -sfn /etc/wazuh-indexer /etc/seceoknight-indexer
```

### B7. Branded agent tool (replaces manage_agents.md)
```
cat > /usr/local/bin/seceoknight-agents << 'EOL'
#!/bin/bash
echo "=== SeceoKnight Agent Management ==="
/var/ossec/bin/manage_agents "$@"
EOL
chmod +x /usr/local/bin/seceoknight-agents
```
Now just run `seceoknight-agents`.

### B8. Hide Wazuh processes from the client user (socuser)
With this, `ps` / `top` as socuser will not show wazuh-analysisd, wazuh-remoted etc. Root and wheel users still see everything.
```
echo 'proc /proc proc defaults,hidepid=2,gid=wheel 0 0' >> /etc/fstab
mount -o remount,hidepid=2,gid=wheel /proc
```
VERIFY (should show only socuser's own processes)
```
su - socuser -c "ps aux"
```

### B9. Close Wazuh ports to everyone except your SIEM server
Port 9200 (indexer) and 55000 (API) answer with "Wazuh" text if someone opens them in a browser. Allow them only from the SeceoKnight SIEM server IP (change 192.168.1.50 to your SIEM IP). Port 1514/1515 stay open for agents.
```
SIEM_IP=192.168.1.50
for p in 9200 55000; do
  iptables -A INPUT -p tcp --dport $p -s $SIEM_IP -j ACCEPT
  iptables -A INPUT -p tcp --dport $p -s 127.0.0.1 -j ACCEPT
  iptables -A INPUT -p tcp --dport $p -j DROP
done
yum install -y iptables-services && service iptables save && systemctl enable iptables
```
(If the client network has a FortiGate in front, you can do the same rule there instead.)

---

## PART C: THINGS THAT MUST STAY "WAZUH" (DO NOT RENAME)

Renaming these breaks the system or your SIEM UI. Parts B6 to B9 already hide them from clients.

| Item | Why it stays |
|---|---|
| Package names (`rpm -qa`) | Built into the RPM database |
| Real service names (wazuh-manager etc.) | Packages and scripts call these names |
| Binaries in /var/ossec/bin (wazuh-analysisd ...) | wazuh-control starts them by name |
| Folders /var/ossec, /etc/wazuh-indexer | Hard coded in the software |
| Index names wazuh-alerts-4.x-* | Your SIEM UI and retention policy read them |

---

## PART D: SECURITY CLEANUP BEFORE EXPORTING THE VHDX

Every client gets an exact copy of this disk. Without this, all clients share the same machine ID, SSH keys and command history.

```
systemctl stop wazuh-manager wazuh-indexer filebeat
rm -rf /var/ossec/logs/alerts/* /var/ossec/logs/archives/*
truncate -s 0 /var/ossec/etc/client.keys
rm -f /etc/ssh/ssh_host_*
truncate -s 0 /etc/machine-id
rm -f /root/.bash_history /home/*/.bash_history
journalctl --rotate && journalctl --vacuum-time=1s
history -c
shutdown -h now
```
SSH keys and machine ID are created fresh on the first boot at the client.

### Per client, after deploying (not in the VHDX)
Change the default passwords (admin/admin, wazuh-wui:wazuh-wui) on each client machine, then put the new ones in that client's SeceoKnight SIEM .env:
```
bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/wazuh-passwords-tool.sh -a
```
Save the output, it shows all new passwords only once.
