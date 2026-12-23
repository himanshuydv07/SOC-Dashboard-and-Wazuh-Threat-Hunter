#!/usr/bin/env bash
set -e; cd "$(dirname "$0")/wazuh-stack/single-node"
sudo sysctl -w vm.max_map_count=262144 || true
[ -f config/wazuh_indexer_ssl_certs/root-ca.pem ] || docker compose -f generate-indexer-certs.yml run --rm generator
docker compose up -d && docker ps --format "table {{.Names}}\t{{.Status}}"
echo "Wait ~2 minutes, then open https://localhost  (admin / SecretPassword)"
