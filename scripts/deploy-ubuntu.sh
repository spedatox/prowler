#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
. /etc/os-release
if [[ "$ID" != ubuntu || "$VERSION_ID" != 24.04 ]]; then
    echo "Ubuntu Server 24.04 LTS is required." >&2
    exit 1
fi
docker compose version >/dev/null
docker info >/dev/null
if [[ ! -f .env ]]; then
    (umask 077; cp -n .env.example .env)
fi
options=(-f docker-compose.yml)
if [[ "${1:-}" == --tls ]]; then
    options+=(-f compose.tls.yml)
elif [[ $# != 0 ]]; then
    echo "Usage: $0 [--tls]" >&2
    exit 2
fi
docker compose "${options[@]}" config --quiet
mode=$(docker compose "${options[@]}" config --format json | python3 -c \
    'import json,sys; print(json.load(sys.stdin)["services"]["app"]["environment"]["PROWLER_MODE"])')
if [[ "$mode" == integration && "${1:-}" != --tls ]]; then
    echo "Integration requires --tls and configured certificates." >&2
    exit 2
fi
docker compose "${options[@]}" up --build --detach --wait
docker compose "${options[@]}" exec -T app python -c \
    'import urllib.request; print(urllib.request.urlopen("http://127.0.0.1:8000/health",timeout=5).read().decode())'
