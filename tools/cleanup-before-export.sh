#!/bin/bash
# =============================================================================
# SeceoKnight Collector: clean up before exporting the VHDX
# Run as root as the very last step, then the VM shuts down.
# Every client gets a copy of this disk, so nothing machine-specific may stay.
# =============================================================================
set -u

echo "=== Stopping services ==="
systemctl stop filebeat seceoknight-manager seceoknight-indexer 2>/dev/null
# All-in-one: also stop the SIEM web services if present
command -v pm2 >/dev/null 2>&1 && pm2 kill >/dev/null 2>&1
systemctl stop nginx 2>/dev/null

echo "=== Clearing logs and alert history ==="
rm -rf /opt/seceoknight/logs/alerts/* /opt/seceoknight/logs/archives/* 2>/dev/null
truncate -s 0 /opt/seceoknight/logs/ossec.log /opt/seceoknight/logs/ossec.json /opt/seceoknight/logs/api.log 2>/dev/null
truncate -s 0 /opt/seceoknight/etc/client.keys 2>/dev/null
rm -f /var/log/filebeat/* /var/log/seceoknight-indexer/*.log* 2>/dev/null
journalctl --rotate >/dev/null 2>&1 && journalctl --vacuum-time=1s >/dev/null 2>&1

echo "=== Removing machine identity (recreated on first boot) ==="
rm -f /etc/ssh/ssh_host_*
# Recreate SSH host keys on first boot (Ubuntu does not do this on its own)
cat > /etc/systemd/system/seceoknight-ssh-keygen.service << 'EOL'
[Unit]
Description=SeceoKnight: create SSH host keys on first boot
Before=ssh.service sshd.service
ConditionPathExists=!/etc/ssh/ssh_host_ed25519_key

[Service]
Type=oneshot
ExecStart=/usr/bin/ssh-keygen -A

[Install]
WantedBy=multi-user.target
EOL
systemctl enable seceoknight-ssh-keygen.service >/dev/null 2>&1
truncate -s 0 /etc/machine-id

echo "=== Stopping cloud-init from running again (the image boots without a seed ISO) ==="
[ -d /etc/cloud ] && touch /etc/cloud/cloud-init.disabled

echo "=== Clearing shell history ==="
rm -f /root/.bash_history /home/*/.bash_history
history -c

echo "=== Done. Shutting down. Export or copy the VHDX after the VM is off. ==="
sleep 3
shutdown -h now
