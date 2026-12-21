#!/usr/bin/env bash
# Start (or `down`) this install's single 1Password Connect server. The Connect
# credentials and TLS key/certificate are read from the 1Password item named in
# data/op-connect/connect.env with `op read`, straight into the compose
# environment; nothing is written to disk.
#
# Needs a live `op` session, so the operator runs it from their signed-in shell
# (see require_op_session in lib.sh). op-connect reads the item at every start,
# which is why there is no secret on disk to start it from.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
args=(-p nanoclaw-op-connect -f "$GW/compose/connect.yaml")
[ "${1:-}" != down ] || { docker compose "${args[@]}" down; exit 0; }
load_connect

export OP_ACCOUNT
require_op_session
# Addressed by UUID, recorded by connect-bootstrap.sh: an item's name may hold
# spaces and may be renamed, and `op read` copes badly with both.
: "${OP_CONNECT_ITEM_ID:?connect.env predates UUID resolution: re-run op-gateway/scripts/connect-bootstrap.sh}"
: "${OP_CONNECT_VAULT_ID:?connect.env predates UUID resolution: re-run op-gateway/scripts/connect-bootstrap.sh}"
tls_id=${OP_CONNECT_TLS_ITEM_ID:-$OP_CONNECT_ITEM_ID}
tls_vault=${OP_CONNECT_TLS_VAULT_ID:-$OP_CONNECT_VAULT_ID}
OP_CONNECT_TLS_KEY=$(op read "op://$tls_vault/$tls_id/server/key")
OP_CONNECT_TLS_CERT=$(op read "op://$tls_vault/$tls_id/server/pem")
creds=$(op_read_credentials_file "$OP_CONNECT_ITEM_ID" "$OP_CONNECT_VAULT_ID" \
  "${OP_CONNECT_ITEM_CATEGORY:-}") ||
  die "cannot read 1password-credentials.json from $OP_CONNECT_ITEM — re-run op-gateway/scripts/connect-bootstrap.sh"
OP_SESSION=$(printf '%s' "$creds" | base64 -w0); unset creds
[ -n "$OP_SESSION" ] && [ -n "$OP_CONNECT_TLS_KEY" ] && [ -n "$OP_CONNECT_TLS_CERT" ] ||
  die "an item field was empty: check $OP_CONNECT_ITEM"
export OP_SESSION OP_CONNECT_TLS_KEY OP_CONNECT_TLS_CERT
docker compose "${args[@]}" up -d --force-recreate --remove-orphans
echo "Connect is up as op-connect:8443 on onecli_onecli"
