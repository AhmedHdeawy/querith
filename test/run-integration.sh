#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p test/.tmp
[ -f test/.tmp/id_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -f test/.tmp/id_ed25519
docker compose -f test/docker-compose.yml up -d --build --wait
npx tsc
QUERITH_IT=1 node --test dist/integration.test.js
[ "${KEEP:-}" = "1" ] || docker compose -f test/docker-compose.yml down -v
