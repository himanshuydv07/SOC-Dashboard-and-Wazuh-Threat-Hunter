#!/usr/bin/env bash
cd "$(dirname "$0")/n8n" && docker compose up -d && echo "n8n -> http://localhost:5678"
