#!/usr/bin/env bash
# Give instance <n> its two OneCLI pieces, without printing either secret:
#   1. its OneCLI agent `op-gateway-<n>` (created if missing) and the agent's
#      proxy URL, written to data/op-gateway-<n>/proxy.env (mode 600);
#   2. a read-only Connect token for this instance's vaults only, minted with
#      `op connect token create`, stored as the OneCLI secret
#      `op-connect-token-<n>` (host op-connect) and attached to that agent alone.
# Every instance reads through the same op-connect server, so the token's vault
# list is what separates one instance from another.
# The token's expiry is recorded with `ncl op-gateway record-token`.
#
#   scripts/connect-token.sh <instance> --server <connect server name or id> [--expires-in 90d]
#
# Re-running mints a new token and swaps the stored secret for it (rotation).
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
load_instance "${1:-}"; shift
load_connect
server=""; ttl=90d
while [ $# -gt 0 ]; do
  case "$1" in
    --server) server=${2:?}; shift 2 ;;
    --expires-in) ttl=${2:?}; shift 2 ;;
    *) die "unknown argument: $1" ;;
  esac
done
[ -n "$server" ] || die "--server is required"
[[ $ttl =~ ^[0-9]+d$ ]] || die "--expires-in must look like 90d"
command -v onecli >/dev/null && command -v op >/dev/null && command -v jq >/dev/null ||
  die "onecli, op and jq are required"
umask 077

agent="op-gateway-$INSTANCE"
agent_id_of() {
  onecli agents list --max 0 --fields id,identifier |
    jq -r --arg a "$agent" '(if type=="array" then . else .data end)[] | select(.identifier==$a) | .id' | head -1
}
agent_id=$(agent_id_of)
if [ -z "$agent_id" ]; then
  onecli agents create --name "$agent" --identifier "$agent" >/dev/null
  agent_id=$(agent_id_of)
fi
[ -n "$agent_id" ] || die "could not find or create the OneCLI agent $agent"

# The agent's proxy URL carries its access token: straight into a 600 file.
tok=$(onecli agents list --max 0 --fields identifier,accessToken |
  jq -r --arg a "$agent" '(if type=="array" then . else .data end)[] | select(.identifier==$a) | .accessToken')
[ -n "$tok" ] && [ "$tok" != null ] || die "OneCLI returned no access token for $agent"
env_kv_compose OP_GATEWAY_PROXY_URL "http://x:$tok@onecli:10255" > "$DATA/proxy.env"
chmod 600 "$DATA/proxy.env"; unset tok

export OP_ACCOUNT
require_op_session
vflags=(); IFS=, read -ra vs <<<"$OP_GATEWAY_VAULTS"
for v in "${vs[@]}"; do vflags+=(--vault "$v,r"); done
tokfile=$(mktemp); trap 'shred -u "$tokfile" 2>/dev/null || rm -f "$tokfile"' EXIT
if ! op connect token create "$agent-$(date +%Y%m%d)" --server "$server" "${vflags[@]}" \
     --expires-in "$ttl" > "$tokfile"; then
  die "op could not mint the token. If it names a vault, the Connect server was not granted it: op connect vault grant --server $server --vault <vault>"
fi
[ -s "$tokfile" ] || die "op returned no token"

secret_name="op-connect-token-$INSTANCE"
secret_ids() {
  onecli secrets list |
    jq -r --arg n "$secret_name" '(if type=="array" then . else .data end)[]? | select(.name==$n) | .id'
}
old_ids=$(secret_ids || true)
# `secrets update` takes its value on the command line, so rotation creates the new
# secret from the file, attaches it, and only then drops the old one.
onecli secrets create --name "$secret_name" --type generic --file "$tokfile" \
  --host-pattern op-connect --header-name Authorization --value-format 'Bearer {value}' >/dev/null
secret_id=""
for id in $(secret_ids); do case " $old_ids " in *" $id "*) ;; *) secret_id=$id ;; esac; done
[ -n "$secret_id" ] || die "could not store the Connect token in OneCLI"
onecli agents grants attach-secret --id "$agent_id" --secret-id "$secret_id" >/dev/null
for id in $old_ids; do
  onecli agents grants detach-secret --id "$agent_id" --secret-id "$id" >/dev/null || true
  onecli secrets delete --id "$id" >/dev/null || echo "warning: old secret $id was not deleted"
done

days=${ttl%d}
expires=$(date -u -d "+$days days" +%Y-%m-%d)
echo "Connect token stored as OneCLI secret $secret_name and attached to agent $agent only (expires $expires)."
if (cd "$ROOT" && bin/ncl op-gateway record-token --instance "$INSTANCE" --expires "$expires" >/dev/null); then
  echo "expiry recorded; the host reminds the operator 10 days before"
else
  echo "run: ncl op-gateway record-token --instance $INSTANCE --expires $expires"
fi
echo "next: op-gateway/scripts/gateway-up.sh $INSTANCE"
