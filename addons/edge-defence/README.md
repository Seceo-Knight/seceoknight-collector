# SeceoKnight Edge Defence rules (collector)

Edge Defence (web filtering, AI phishing and malware checks on the PCs) runs on the AI machine.
Its security events are sent to the collector by the SeceoKnight agent on that machine, and these rules
turn them into alerts in the SIEM (and for the AI analysis):

| Rule | Level | When |
|---|---|---|
| 100601 | 5 | A PC was blocked from a site (block rule) |
| 100602 | 12 | The AI stopped a phishing site |
| 100603 | 12 | The AI found malware in a download |
| 100604 | 12 | A web attack (XSS, SQL injection) was blocked |
| 100612 | 12 | The filter settings on a PC were changed (tampering) |
| 100613 | 7 | A PC stopped reporting |
| 100611 | 10 | Any other high Edge Defence alert |

## Install (on the collector, as root)

```
bash /root/seceoknight-collector/addons/edge-defence/install-edge-defence-rules.sh
```

It checks the rules with the manager and puts the old files back if the check fails. Safe to run again.

## Check

After Edge Defence blocked something on a PC, the alert shows in the SIEM within a minute.
On the collector: `grep -c seceoknight_edge /opt/seceoknight/logs/alerts/alerts.json`
