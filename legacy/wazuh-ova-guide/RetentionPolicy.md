# 📦 Seceoknight Retention Policy Setup (90 Days)

### 🛠️ Step 1: Create Retention Policy File
```
nano /root/seceoknight-retention-90d.json
```
### 🚀 Step 2: Upload Policy to Wazuh Indexer
```
curl -k -u admin -X PUT \
"https://localhost:9200/_plugins/_ism/policies/seceoknight-90d" \
-H "Content-Type: application/json" \
-d @/root/seceoknight-retention-90d.json
```

### 📌 Step 3: Apply Policy to Alert Indices
```
curl -k -u admin -X POST \
"https://localhost:9200/_plugins/_ism/add/wazuh-alerts-4.x-*" \
-H "Content-Type: application/json" \
-d '{"policy_id":"seceoknight-90d"}'
```
