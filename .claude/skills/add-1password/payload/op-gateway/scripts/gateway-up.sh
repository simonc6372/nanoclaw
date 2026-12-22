#!/usr/bin/env bash
# Build and start (or `down`) instance <n>'s op-gateway container. Needs
# data/op-gateway-<n>/proxy.env, written by scripts/connect-token.sh.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
load_instance "${1:-}"
args=(-p "nanoclaw-op-gateway-$INSTANCE" -f "$GW/compose/gateway.yaml" --env-file "$DATA/instance.env")
# `down` must work without proxy.env (teardown may have deleted it, or the token was
# never minted), but compose interpolates the whole file first, so give it a stand-in.
[ "${2:-}" != down ] || { OP_GATEWAY_PROXY_URL=unused docker compose "${args[@]}" down; exit 0; }
[ -f "$DATA/proxy.env" ] || die "no $DATA/proxy.env: run op-gateway/scripts/connect-token.sh $INSTANCE first"
docker compose "${args[@]}" --env-file "$DATA/proxy.env" up -d --build
echo "op-gateway-$INSTANCE started; status: $DATA/state/status.json"
