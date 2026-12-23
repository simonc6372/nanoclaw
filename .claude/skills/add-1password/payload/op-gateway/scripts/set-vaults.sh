#!/usr/bin/env bash
# Add a vault to, or remove one from, an op-gateway instance.
#
#   scripts/set-vaults.sh <instance> add|remove <vault name or UUID>
#       [--server <connect server>] [--expires-in 90d]
#
# An instance serves exactly the vaults its Connect token can read, and a token's
# vaults are fixed when it is minted. So this mints a replacement token for the new
# list and swaps it in (connect-token.sh does the minting and the OneCLI swap), then
# deletes the instance's earlier tokens in 1Password. The gateway reports the new
# list in its status file within seconds; NanoClaw reads it from there. No restart,
# unless the swap had to write a new proxy.env (the gateway runs as a OneCLI agent
# with another name, as on installs from before op-gateway-<n>): then the running
# gateway still uses its old agent, and this exits 75 to say gateway-up.sh is needed.
#
# `ncl op-gateway add-vault|remove-vault` run this script. It needs a signed-in `op`
# session, which lives in the shell that created it: when there is none it changes
# nothing and exits 78, so the caller can tell the operator to run it from theirs.
#
# add:    resolves the vault in the account, grants the Connect server read access to
#         it if the server cannot see it yet, mints a token with the vault included.
# remove: refuses while any group holds a grant on the vault, and refuses to leave
#         the instance with no vault.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

NO_SESSION=78
RESTART_NEEDED=75
usage() { die "usage: $0 <instance> add|remove <vault> [--server <name>] [--expires-in 90d]"; }
[ $# -ge 3 ] || usage
load_instance "$1"; action=$2; vault=$3; shift 3
case "$action" in add|remove) ;; *) usage ;; esac
case "$vault" in
  ""|-*) die "vault must be a name or UUID, not empty and not starting with '-'" ;;
esac
server=${OP_CONNECT_SERVER:-}; ttl=90d
while [ $# -gt 0 ]; do
  case "$1" in
    --server) server=${2:?}; shift 2 ;;
    --expires-in) ttl=${2:?}; shift 2 ;;
    *) die "unknown argument: $1" ;;
  esac
done
load_connect
command -v onecli >/dev/null && command -v op >/dev/null && command -v jq >/dev/null ||
  die "onecli, op and jq are required"
[ -n "$server" ] ||
  die "no Connect server recorded for instance $INSTANCE yet: pass --server <the Connect server's name> (it is remembered afterwards)"

export OP_ACCOUNT
if ! op whoami --account "$OP_ACCOUNT" >/dev/null 2>&1; then
  echo "op is not signed in for $OP_ACCOUNT, and nothing has been changed. A session belongs to the shell that created it, so run this from a shell where you are signed in:

    eval \$(op signin --account $OP_ACCOUNT)
    op-gateway/scripts/set-vaults.sh $INSTANCE $action '$vault' --server '$server'" >&2
  exit "$NO_SESSION"
fi

# The vault, as the account knows it. A name that is not in the account stops here.
vjson=$(op vault get "$vault" --account "$OP_ACCOUNT" --format json 2>/dev/null) ||
  die "no vault '$vault' in $OP_ACCOUNT, or this account cannot see it"
vid=$(jq -r .id <<<"$vjson"); vname=$(jq -r .name <<<"$vjson")
[ -n "$vid" ] && [ "$vid" != null ] || die "op returned no id for vault '$vault'"

# The vaults the instance serves now: what its token can read, which the gateway
# reports. instance.env is only the fallback for a gateway that has not reported.
current=()
status=${OP_GATEWAY_STATE_DIR:-$DATA/state}/status.json
if [ -r "$status" ] && [ "$(jq -r '.vaults|type' "$status" 2>/dev/null)" = array ]; then
  mapfile -t current < <(jq -r '.vaults[].id' "$status")
else
  IFS=, read -ra listed <<<"${OP_GATEWAY_VAULTS:-}"
  for v in "${listed[@]}"; do
    [ -n "$v" ] || continue
    id=$(op vault get "$v" --account "$OP_ACCOUNT" --format json 2>/dev/null | jq -r .id) ||
      die "instance.env lists vault '$v', which this account cannot see; fix OP_GATEWAY_VAULTS in $DATA/instance.env"
    current+=("$id")
  done
fi

have() { local x; for x in "${current[@]}"; do [ "$x" = "$vid" ] && return 0; done; return 1; }
next=()
case "$action" in
  add)
    if have; then
      echo "instance $INSTANCE already serves $vname ($vid); nothing to do"
      exit 0
    fi
    next=("${current[@]}" "$vid")
    ;;
  remove)
    have || die "instance $INSTANCE does not serve $vname ($vid)"
    for x in "${current[@]}"; do [ "$x" = "$vid" ] || next+=("$x"); done
    [ ${#next[@]} -gt 0 ] ||
      die "$vname is the instance's only vault. Removing it would leave a token that reads nothing; remove the instance instead (ncl op-gateway remove-instance)"
    # A grant on a vault the token can no longer read just stops resolving. Refuse
    # rather than leave a group holding a grant that cannot work. The ncl wrapper has
    # already checked and says so with NANOCLAW_GRANTS_CHECKED=1.
    if [ "${NANOCLAW_GRANTS_CHECKED:-}" != 1 ]; then
      held=$("$ROOT/bin/ncl" op-gateway list --vault "$vid" --instance "$INSTANCE" --json | jq '.data.grants | length') ||
        die "could not check whether groups hold grants on $vname; nothing was changed"
      [ "$held" = 0 ] ||
        die "$held grant(s) on $vname are still held. See ncl op-gateway list --vault '$vname' --instance $INSTANCE, revoke them, then run this again"
    fi
    ;;
esac

if [ "$action" = add ]; then
  # The Connect server can only hand a token vaults it was itself granted. A server that
  # already has it may refuse the repeat, so a failure here is not fatal: minting says
  # whether the server really cannot see the vault.
  echo "granting Connect server $server read access to $vname if it has none"
  op connect vault grant --server "$server" --vault "$vid" >/dev/null 2>&1 || true
fi

# A fingerprint of proxy.env, to tell afterwards whether the gateway's agent changed.
# Kept in memory only; the file holds a credential.
proxy_sum() { sha256sum "$DATA/proxy.env" 2>/dev/null | cut -d' ' -f1 || true; }
sum_before=$(proxy_sum)

csv=$(IFS=,; echo "${next[*]}")
echo "minting a token for instance $INSTANCE covering ${#next[@]} vault(s), $action $vname"
"$GW/scripts/connect-token.sh" "$INSTANCE" --server "$server" --expires-in "$ttl" \
  --vaults "$csv" --revoke-old

if [ "$(proxy_sum)" != "$sum_before" ]; then
  if [ "$action" = remove ]; then
    until_then="it still reads $vname through the old agent's token"
  else
    until_then="it does not serve $vname"
  fi
  if [ -z "$sum_before" ]; then
    why="no gateway has been started for it yet (there was no proxy.env)"
  else
    why="the running gateway still uses its earlier OneCLI agent (see the NOTICE above)"
  fi
  echo "
not done yet: the token for instance $INSTANCE now covers ${#next[@]} vault(s), but $why.
Until the gateway is (re)created $until_then. Run:

    op-gateway/scripts/gateway-up.sh $INSTANCE" >&2
  exit "$RESTART_NEEDED"
fi
echo "done: instance $INSTANCE now serves ${#next[@]} vault(s). The gateway reports the new list within OP_GATEWAY_VAULT_INTERVAL (10s)."
