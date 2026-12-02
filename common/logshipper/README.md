# SeceoKnight Log Shipper (Filebeat)

Ships alerts from the SeceoKnight manager into the SeceoKnight indexer.
Filebeat itself is the Elastic filebeat-oss 7.10.2 package. These files replace the Wazuh module and settings.

| File | Installed to | What it does |
|---|---|---|
| filebeat.yml | /etc/filebeat/filebeat.yml | Connects to the indexer over HTTPS and loads the seceoknight module |
| seceoknight-template.json | /etc/filebeat/seceoknight-template.json | Index template for seceoknight-alerts-4.x-* and seceoknight-archives-4.x-* |
| seceoknight-module/ | /usr/share/filebeat/module/seceoknight/ | Reads /opt/seceoknight/logs/alerts/alerts.json and writes to seceoknight-alerts-4.x-YYYY.MM.DD |

Index names after this change:
- Alerts: seceoknight-alerts-4.x-*
- Archives (if enabled): seceoknight-archives-4.x-*

SeceoKnight SIEM backend/.env:
SECEOKNIGHT_INDEX=seceoknight-alerts-*
