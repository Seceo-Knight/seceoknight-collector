# CONFIGURATION GUIDE

### TERMINAL BANNER

1. 
```
mv /usr/lib/motd.d/40-wazuh-banner /usr/lib/motd.d/40-wazuh-banner.bak 2>/dev/null || true
```
```
nano /usr/lib/motd.d/40-wazuh-banner
```
```
================================================================================

    ███████╗███████╗ ██████╗███████╗ ██████╗ 
    ██╔════╝██╔════╝██╔════╝██╔════╝██╔═══██╗
    ███████╗█████╗  ██║     █████╗  ██║   ██║
    ╚════██║██╔══╝  ██║     ██╔══╝  ██║   ██║
    ███████║███████╗╚██████╗███████╗╚██████╔╝
    ╚══════╝╚══════╝ ╚═════╝╚══════╝ ╚═════╝ 

                  ██████╗ ██████╗ ██╗     ██╗     ███████╗ ██████╗████████╗ ██████╗ ██████╗ 
                 ██╔════╝██╔═══██╗██║     ██║     ██╔════╝██╔════╝╚══██╔══╝██╔═══██╗██╔══██╗
                 ██║     ██║   ██║██║     ██║     █████╗  ██║        ██║   ██║   ██║██████╔╝
                 ██║     ██║   ██║██║     ██║     ██╔══╝  ██║        ██║   ██║   ██║██╔══██╗
                 ╚██████╗╚██████╔╝███████╗███████╗███████╗╚██████╗   ██║   ╚██████╔╝██║  ██║
                  ╚═════╝ ╚═════╝ ╚══════╝╚══════╝╚══════╝ ╚═════╝   ╚═╝    ╚═════╝ ╚═╝  ╚═╝

                         S E C E O - C O L L E C T O R
                        Log Ingestion & Forwarding Node
================================================================================
```
```
rm -r /usr/lib/motd.d/40-wazuh-banner.bak
```

2.
```
nano /etc/motd
```
```
================================================================================

    ███████╗███████╗ ██████╗███████╗ ██████╗ 
    ██╔════╝██╔════╝██╔════╝██╔════╝██╔═══██╗
    ███████╗█████╗  ██║     █████╗  ██║   ██║
    ╚════██║██╔══╝  ██║     ██╔══╝  ██║   ██║
    ███████║███████╗╚██████╗███████╗╚██████╔╝
    ╚══════╝╚══════╝ ╚═════╝╚══════╝ ╚═════╝ 

                  ██████╗ ██████╗ ██╗     ██╗     ███████╗ ██████╗████████╗ ██████╗ ██████╗ 
                 ██╔════╝██╔═══██╗██║     ██║     ██╔════╝██╔════╝╚══██╔══╝██╔═══██╗██╔══██╗
                 ██║     ██║   ██║██║     ██║     █████╗  ██║        ██║   ██║   ██║██████╔╝
                 ██║     ██║   ██║██║     ██║     ██╔══╝  ██║        ██║   ██║   ██║██╔══██╗
                 ╚██████╗╚██████╔╝███████╗███████╗███████╗╚██████╗   ██║   ╚██████╔╝██║  ██║
                  ╚═════╝ ╚═════╝ ╚══════╝╚══════╝╚══════╝ ╚═════╝   ╚═╝    ╚═════╝ ╚═╝  ╚═╝

                         S E C E O - C O L L E C T O R
                        Log Ingestion & Forwarding Node
================================================================================
```

### LOGIN SCREEN

1. 

```
nano /etc/issue
```
```
================================================================================

                       SECEOKNIGHT • SECURITY PLATFORM

                       ENTERPRISE LOG COLLECTION NODE

================================================================================

  ⚠  AUTHORIZED ACCESS ONLY

  This is a secured system. All access is monitored and recorded.
  Unauthorized use is strictly prohibited and may lead to legal consequences.

  Node      : sec-collector
  Platform  : Seceoknight SIEM
  Location  : Mumbai, India

================================================================================
```

### CREATING USER with ACCESS

1. Creating User

```
sudo adduser seceoknight-user
```
```
sudo passwd seceoknight-user
```
2. Granting full system access

```
sudo usermod -aG wheel seceoknight-user
```
VERIFY
```
sudo -l -U seceoknight-user
```
3. Added to wazuh wheel & group for smillar role access

```
sudo usermod -aG wazuh seceoknight-user
```
VERIFY
```
id seceoknight-user
```

### Normal User for client
```
sudo adduser socuser
```
verify the user have no root access
```
id socuser
```
create login password for this "socuser"
```
sudo passwd socuser
```

### TIMEZONE SETTING

```
sudo timedatectl set-timezone Asia/Kolkata
```

## BRANDING SYSTEM SERVICES of LOG COLLECTOR

1. Symlink Method (Systemctl branded commands)

```
ln -sf /etc/systemd/system/wazuh-manager.service /etc/systemd/system/seceoknight-manager.service
ln -sf /etc/systemd/system/wazuh-indexer.service /etc/systemd/system/seceoknight-indexer.service
```
2. Update Service Descriptions
```
systemctl set-property wazuh-manager.service Description="Seceoknight Log Collector Engine"
systemctl set-property wazuh-indexer.service Description="Seceoknight Data Index Service"
systemctl set-property filebeat.service Description="Seceoknight Log Shipper Service"
```
3. Create Wrapper Scripts
```
cat > /usr/local/bin/seceoknight-manager << 'EOL'
#!/bin/bash
echo "=== Seceoknight Log Collector Engine ==="
systemctl "$1" wazuh-manager "${@:2}"
EOL

cat > /usr/local/bin/seceoknight-indexer << 'EOL'
#!/bin/bash
echo "=== Seceoknight Data Index Service ==="
systemctl "$1" wazuh-indexer "${@:2}"
EOL

cat > /usr/local/bin/seceoknight-logshipper << 'EOL'
#!/bin/bash
echo "=== Seceoknight Log Shipper Service ==="
systemctl "$1" filebeat "${@:2}"
EOL

cat > /usr/local/bin/seceoknight << 'EOL'
#!/bin/bash
echo "=== Seceoknight Collector Management ==="
case "$1" in
  start|stop|restart|status|enable|disable)
    systemctl "$1" wazuh-manager wazuh-indexer filebeat
    ;;
  *)
    echo "Usage: seceoknight {start|stop|restart|status|enable|disable}"
    ;;
esac
EOL
```
```
chmod +x /usr/local/bin/seceoknight-*
chmod +x /usr/local/bin/seceoknight
```

```
systemctl daemon-reload
```
 VERIFY

```
seceoknight status
seceoknight-manager status
seceoknight-indexer status
```
### HOSTNAME CHANGE
```
hostnamectl set-hostname sec-collector
```

### STATIC IP CONFIGURATION
```
nano /etc/systemd/network/20-eth0.network
```
ADD
```
[Match]
Name=eth0

[Network]
Address=192.168.1.100/24
Gateway=192.168.1.1
DNS=192.168.1.1
DNS=8.8.8.8
```
Then restart networking:
```
systemctl restart systemd-networkd
```
### BOOT IMAGE

1. To check path of boot image
```
nano /etc/default/grub
```

2. Here change this image to our custom image. please find the image in our git name is seceoknight_boot.png (GET ACCESS USING WinSCP to move our image to Server)
```
GRUB_BACKGROUND="/boot/grub2/seceoknight.png"
```
Save it and Update the grub
```
grub2-mkconfig -o /boot/grub2/grub.cfg
```

### BLOCK DIRECT LOGIN FOR WAZUH-USER

```
usermod -s /sbin/nologin wazuh-user
```
### MOST IMPORTANT
```
nano /etc/wazuh-indexer/opensearch.yml
```
Make this network.host: "127.0.0.1" to network.host: "0.0.0.0"


### Get JWT Toke
```
curl -u <USER>:<PASSWORD> -k -X POST “https://<HOST_IP>:55000/security/user/authenticate”

In the <user> and <password> sections, enter your API credentials. The default is wazuh-wui:wazuh-wui.
```

### CLEANUP BEFORE EXPORT
```
systemctl stop seceoknight-manager seceoknight-indexer filebeat 2>/dev/null || true
```
```
rm -rf /var/ossec/logs/alerts/*
rm -rf /var/ossec/logs/archives/*
```

```
systemctl restart seceoknight-manager seceoknight-indexer filebeat
```

Check everything loaded and Active
```
seceoknight status
```
### AFTER EVERYTHING DONE DO IT
```
sudo systemctl stop wazuh-dashboard
sudo systemctl disable wazuh-dashboard
```
