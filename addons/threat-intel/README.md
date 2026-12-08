# SeceoKnight Threat Intelligence (AbuseIPDB, brute force, DLP)

Three sets of detections for the SeceoKnight collector, installed with one command:

| Part | Alerts on | Needs |
|---|---|---|
| **AbuseIPDB** malicious IPs | FortiGate traffic to or from a bad IP (101103, 101104, critical 100950 if it was allowed), Windows connections to a bad IP (Sysmon event 3, 101105), Office 365 sign-ins from a bad IP (101106) | AbuseIPDB API key, and the log sources below |
| **FortiGate brute force** | 3 failed logins from one IP in 2 minutes (100200), 30 failed logins in 60 seconds from anywhere (100201) | FortiGate syslog |
| **DLP and USB** | Sensitive file added, changed or deleted (salary, payroll, invoice, confidential...) (100500 to 100502), .exe added in Downloads, Desktop or Documents (100503), script or installer added there (100504), USB storage connected (111000) | Windows agent settings, see 3 |

```
AbuseIPDB (daily 05:15) → collector list abuseipdb_blacklist → rules → alerts in the SIEM
                        → blocked_ips.txt on port 8080 → FortiGate External Connector → Deny policy
```

## 1. Collector (as root)

**Get the AbuseIPDB key** (free, once):
1. Go to https://www.abuseipdb.com and log in (or sign up, it is free).
2. Click your account name at the top right, then **API**.
3. Click **Create Key**, name it `SeceoKnight`, and copy the key.

Then, with your key:

```
bash /root/seceoknight-collector/addons/threat-intel/install-threat-intel.sh --key YOUR-ABUSEIPDB-KEY --fortigate FORTIGATE_IP
```

- `--fortigate` is optional. With it, the collector accepts syslog from that FortiGate (UDP 514) and
  shares the block list on port 8080. Both are open only to that one IP.
- Without `--key`, only your own IPs are flagged. Add the key later by running the command again with it.
- The script checks the settings with the manager and puts the old files back if the check fails.
  It schedules the daily update and runs the first one. Safe to run again.

Check:
```
tail -5 /var/log/seceoknight-abuseipdb-update.log      # after the first night
wc -l /opt/seceoknight/etc/lists/abuseipdb_blacklist
curl -s http://127.0.0.1:8080/blocked_ips.txt | head    # only with --fortigate
```

**Your own lists** (in `/opt/seceoknight/etc/lists/`, one IPv4 per line):

| File | What |
|---|---|
| `abuseipdb_blacklist` | the list the rules use. Rebuilt every day, do not edit |
| `abuseipdb-local` | **your own** IPs to flag and block |
| `ip-allowlist` | IPs that are **never** flagged or blocked (false positives, your own public IPs) |

After editing one of them, run `/usr/local/bin/update-seceoknight-abuseipdb.sh`.
IPs reported by AbuseIPDB stay in the list for 30 days after they were last reported.
Private addresses (10.x, 192.168.x, 172.16-31.x) are never added.

## 2. FortiGate

**a. Send logs to the collector** (CLI):
```
config log syslogd setting
    set status enable
    set server "COLLECTOR_IP"
    set port 514
end
```

**b. Add the block list.** Add this in your firewall: `http://COLLECTOR_IP:8080/blocked_ips.txt`

1. Security Fabric > External Connectors > Create New > **IP Address** (threat feed)
2. Name `SeceoKnightFeed`, URI `http://COLLECTOR_IP:8080/blocked_ips.txt`, HTTP basic authentication off,
   refresh rate 5 minutes, status on. OK.
3. Policy & Objects > Firewall Policy > Create New: name `Block SeceoKnight Feed`, incoming interface WAN1,
   outgoing interface any (or internal), source `SeceoKnightFeed`, destination all, schedule always,
   service ALL, action **Deny**, log violation traffic on. OK. Do the same for WAN2.
4. Make a second policy the other way round (source all, destination `SeceoKnightFeed`) to also stop
   computers inside from connecting to bad IPs.

Move the Deny policies to the top of the list so they are checked first.

## 3. Windows endpoints (for DLP, USB and Sysmon alerts)

These rules only fire when the agent sends the matching events:

- **USB (111000):** turn on "Audit PNP Activity" (Group Policy: Advanced Audit Policy > Detailed Tracking),
  or on one PC: `auditpol /set /subcategory:"Plug and Play Events" /success:enable`
- **DLP (100500 to 100504):** nothing to do by hand. The install script tells every Windows agent (central
  setting, shared `agent.conf`, group `default`) to watch the **Desktop, Downloads and Documents of every
  user** (`C:\Users\*\...`, also the OneDrive copies), whatever the user names are. The agents pick it up within
  about 10 minutes. To keep the first scan fast and the database small, only the files the DLP rules look at
  are tracked (sensitive words in the name or folder, programs and scripts), up to 6 folder levels deep. The
  first scan after the agent picks it up takes a few minutes; alerts start when the agent's `ossec.log` says
  `(6012): Real-time file integrity monitoring started`. Check on a Windows PC: `findstr /i "Downloads" "C:\Program Files (x86)\ossec-agent\shared\agent.conf"`.
- **Sysmon (101105):** Sysmon must be installed on the PC. The agents are told to read its log by the same
  central setting.
- **Office 365 (101106):** the collector's Office 365 module must be set up for the client's tenant.

## Remove

```
rm /opt/seceoknight/etc/rules/seceoknight-threat-intel.xml /etc/cron.d/seceoknight-abuseipdb-update
rm -f /etc/nginx/sites-enabled/seceoknight-feed /etc/nginx/conf.d/seceoknight-feed.conf && systemctl reload nginx
```
Then remove the `<list>etc/lists/abuseipdb_blacklist</list>` line and the "SeceoKnight threat-intel" syslog block
from `/opt/seceoknight/etc/ossec.conf`, and run `systemctl restart seceoknight-manager`.
