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
#
#   --vaults a,b,c   mint for these vaults instead of the instance.env list, and on
#                    success make that list the instance's (set-vaults.sh does this)
#   --revoke-old     afterwards delete this instance's earlier Connect tokens in
#                    1Password, so a vault dropped from the list is really out of reach
#
# The server name is remembered in instance.env (OP_CONNECT_SERVER), so later
# rotations need no --server.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
load_instance "${1:-}"; shift
load_connect
server=${OP_CONNECT_SERVER:-}; ttl=90d; new_vaults=""; revoke_old=0
while [ $# -gt 0 ]; do
  case "$1" in
    --server) server=${2:?}; shift 2 ;;
    --expires-in) ttl=${2:?}; shift 2 ;;
    --vaults) new_vaults=${2:?}; shift 2 ;;
    --revoke-old) revoke_old=1; shift ;;
    *) die "unknown argument: $1" ;;
  esac
done
[ -n "$server" ] || die "--server is required (the Connect server's name; it is remembered after the first run)"
[ -z "$new_vaults" ] || OP_GATEWAY_VAULTS=$new_vaults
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

# The proxy URL the running gateway was started with, if any. A gateway reads
# proxy.env only when it is created, so if this run writes a different one (an
# install whose gateway runs as an agent named otherwise, or a regenerated access
# token) the running gateway keeps the old agent until gateway-up.sh recreates it.
# The old token is held only long enough to compare it, never printed.
had_proxy_env=0; prev_tok=""
if [ -f "$DATA/proxy.env" ]; then
  had_proxy_env=1
  prev_tok=$(sed -n "s|^OP_GATEWAY_PROXY_URL='http://x:\([^@']*\)@.*|\1|p" "$DATA/proxy.env" | head -1)
fi

# The agent's proxy URL carries its access token: straight into a 600 file.
tok=$(onecli agents list --max 0 --fields identifier,accessToken |
  jq -r --arg a "$agent" '(if type=="array" then . else .data end)[] | select(.identifier==$a) | .accessToken')
[ -n "$tok" ] && [ "$tok" != null ] || die "OneCLI returned no access token for $agent"
env_kv_compose OP_GATEWAY_PROXY_URL "http://x:$tok@onecli:10255" > "$DATA/proxy.env"
chmod 600 "$DATA/proxy.env"
agent_changed=0; prev_agent=""
if [ "$had_proxy_env" = 1 ] && [ "$prev_tok" != "$tok" ]; then
  agent_changed=1
  if [ -n "$prev_tok" ]; then
    prev_agent=$(onecli agents list --max 0 --fields identifier,accessToken |
      PREV_TOK=$prev_tok jq -r '(if type=="array" then . else .data end)[] | select(.accessToken==env.PREV_TOK) | .identifier' |
      head -1 || true)
  fi
fi
unset tok prev_tok

export OP_ACCOUNT
require_op_session
vflags=(); IFS=, read -ra vs <<<"$OP_GATEWAY_VAULTS"
for v in "${vs[@]}"; do vflags+=(--vault "$v,r"); done
# Earlier tokens of this instance, noted before the new one exists so --revoke-old
# can never delete it. Only names this script mints count: <agent>-YYYYMMDD, or that
# with a -N suffix. A bare prefix match would also take instance main-2's tokens
# (op-gateway-main-2-...) when changing main.
old_tokens=""
if [ "$revoke_old" = 1 ]; then
  old_tokens=$(op connect token list --server "$server" --format json 2>/dev/null |
    jq -r --arg p "$agent-" '(if type=="array" then . else [] end)[] |
      (.name // .Name // "") as $n |
      select(($n | startswith($p)) and ($n | ltrimstr($p) | test("^[0-9]{8}(-[0-9]+)?$"))) |
      (.id // .ID)' || true)
fi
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

# Remember what this token was minted for. Written only now, after the swap, so a
# failed mint leaves instance.env as it was.
set_instance_env OP_CONNECT_SERVER "$server"
[ -z "$new_vaults" ] || set_instance_env OP_GATEWAY_VAULTS "$new_vaults"

for id in $old_tokens; do
  op connect token delete "$id" --server "$server" >/dev/null 2>&1 ||
    echo "warning: could not delete the earlier Connect token $id; delete it by hand: op connect token delete $id --server $server"
done

days=${ttl%d}
expires=$(date -u -d "+$days days" +%Y-%m-%d)
echo "Connect token stored as OneCLI secret $secret_name and attached to agent $agent only (expires $expires)."
if (cd "$ROOT" && bin/ncl op-gateway record-token --instance "$INSTANCE" --expires "$expires" >/dev/null); then
  echo "expiry recorded; the host reminds the operator 10 days before"
else
  echo "run: ncl op-gateway record-token --instance $INSTANCE --expires $expires"
fi
if [ "$agent_changed" = 1 ]; then
  echo "
NOTICE: the running gateway op-gateway-$INSTANCE still uses the OneCLI agent ${prev_agent:-it was started with}, not $agent.
It keeps reading with that agent's token until it is recreated, so the new token is not in use yet. Run now:

    op-gateway/scripts/gateway-up.sh $INSTANCE

Then clean up what the old agent held, which this script does not touch: in OneCLI the agent ${prev_agent:-(the one whose proxy URL was in proxy.env)}
and any op-connect secret attached to it alone, and in 1Password the Connect token it used (op connect token list --server $server)."
elif [ "$had_proxy_env" = 0 ]; then
  echo "next: op-gateway/scripts/gateway-up.sh $INSTANCE"
else
  echo "the running gateway already uses agent $agent; OneCLI injects the new token on its next request, no restart needed"
fi
