@echo off
REM Starts the Wazuh 4.7.0 single-node stack (manager + indexer + dashboard).
REM If you already run your own wazuh-docker-4.7.0 folder, use THAT one instead:
REM   cd <your>\wazuh-docker-4.7.0\single-node  &&  docker compose up -d
cd /d "%~dp0wazuh-stack\single-node"
if not exist config\wazuh_indexer_ssl_certs\root-ca.pem (
  echo First run: generating certificates...
  docker compose -f generate-indexer-certs.yml run --rm generator
)
docker compose up -d
echo.
echo Wait ~2 minutes, then open https://localhost  (admin / SecretPassword)
docker ps --format "table {{.Names}}\t{{.Status}}"
pause
