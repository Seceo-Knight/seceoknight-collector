#!/bin/bash
# =============================================================================
# SeceoKnight: indexer "yellow" with unassigned shards on a one-machine collector.
# A replica copy must live on a second indexer node; with one node it can never be
# placed, so the indexer reports yellow. This sets the replicas of every index to 0
# and makes new indices start with 0 (the setup scripts do this too). Data is not touched.
#
#   sudo bash tools/fix-indexer-yellow.sh
# =============================================================================
set -uo pipefail
GREEN='\033[0;32m'; RED='\033[0;31m'; NC='\033[0m'
[[ $EUID -eq 0 ]] || { echo -e "${RED}Run as root${NC}"; exit 1; }
read -r -s -p "Indexer admin password: " P; echo
U="https://127.0.0.1:9200"
code=$(curl -sk -o /dev/null -w '%{http_code}' -u "admin:$P" "$U")
[[ "$code" == "200" ]] || { echo -e "${RED}The indexer did not accept that password (HTTP $code)${NC}"; exit 1; }
echo "Before: $(curl -sk -u "admin:$P" "$U/_cluster/health" | grep -o '"status":"[a-z]*"\|"unassigned_shards":[0-9]*' | tr '\n' ' ')"
curl -sk -u "admin:$P" -X PUT "$U/_template/seceoknight-single-node" -H 'Content-Type: application/json' \
  -d '{"index_patterns":["*"],"order":-100,"settings":{"number_of_replicas":0}}' >/dev/null
# the daily index management history index ignores the template, so set its own setting to 0
r=$(curl -sk -u "admin:$P" -X PUT "$U/_cluster/settings" -H 'Content-Type: application/json' \
  -d '{"persistent":{"plugins.index_state_management.history.number_of_replicas":0}}')
echo "  index management history: $(echo "$r" | grep -q '"acknowledged":true' && echo 'new ones start with 0 replicas' || echo "$r")"
# protected system indices (.opendistro-*) only accept the indexer's admin certificate
CERT=""; KEY=""
for d in /etc/seceoknight-indexer/certs /etc/wazuh-indexer/certs /root/seceoknight-certs; do
  if [[ -f "$d/admin.pem" && -f "$d/admin-key.pem" ]]; then CERT="$d/admin.pem"; KEY="$d/admin-key.pem"; break; fi
done
for idx in $(curl -sk -u "admin:$P" "$U/_cat/shards?h=index,prirep,state" | awk '$2=="r" && $3=="UNASSIGNED" {print $1}' | sort -u); do
  r=$(curl -sk -u "admin:$P" -X PUT "$U/$idx/_settings" -H 'Content-Type: application/json' -d '{"index":{"number_of_replicas":0}}')
  if ! echo "$r" | grep -q '"acknowledged":true' && [[ -n "$CERT" ]]; then
    r=$(curl -sk --cert "$CERT" --key "$KEY" -X PUT "$U/$idx/_settings" -H 'Content-Type: application/json' -d '{"index":{"number_of_replicas":0}}')
  fi
  echo "  $idx: $(echo "$r" | grep -q '"acknowledged":true' && echo 'replicas set to 0' || echo "$r")"
done
sleep 5
echo -e "${GREEN}After:  $(curl -sk -u "admin:$P" "$U/_cluster/health" | grep -o '"status":"[a-z]*"\|"unassigned_shards":[0-9]*' | tr '\n' ' ')${NC}"
unset P
