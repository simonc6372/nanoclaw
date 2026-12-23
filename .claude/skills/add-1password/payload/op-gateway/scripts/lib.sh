# Shared by the op-gateway scripts. Source it; do not run it.
#
# Provides ROOT (the NanoClaw checkout) and GW (the op-gateway directory), plus:
#   require_op_session        — demand a live `op` session, with the fix if there is none
#   env_kv <key> <value>      — KEY='value' for an .env file only the shell sources
#   env_kv_compose <key> <val> — KEY='value' for one the shell AND compose both read
#   load_connect              — the install's single op-connect settings (data/op-connect/connect.env)
#   load_instance <n>         — INSTANCE, DATA (data/op-gateway-<n>) and that instance's instance.env
#   set_instance_env <k> <v>  — set one KEY='value' line in that instance.env
# Never echoes a credential.
GW=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
ROOT=$(cd "$GW/.." && pwd)
CONNECT_DIR=$ROOT/data/op-connect
INSTANCES_FILE=${NANOCLAW_OP_GATEWAY_INSTANCES:-$HOME/.config/nanoclaw/op-gateway-instances.json}

die() { echo "error: $*" >&2; exit 1; }

# One KEY='value' line for an .env file that load_connect / load_instance later
# source as shell. Everything these files hold comes from 1Password or from the
# operator's command line — account names, item references, vault names, paths —
# so a value can carry a space (`... Credentials File-old`), an apostrophe, or a
# `$`. Written bare, a space ends the assignment and the rest of the line is run
# as a command; single quotes stop every expansion, and an embedded single quote
# is closed, escaped and reopened.
#
# Use this ONLY for a file nothing but the shell reads — today, connect.env.
env_kv() {
  local v=${2-}
  printf "%s='%s'\n" "$1" "${v//\'/\'\\\'\'}"
}

# The same, for an .env file with two readers: the shell sources it AND
# `docker compose --env-file` parses it (instance.env and proxy.env both go to
# compose in gateway-up.sh). Compose's parser strips single quotes but does not
# understand the shell's '\'' escape — it stops with `unexpected character "\"
# in variable name` — so a value containing a single quote has no quoting form
# both readers accept. Rather than emit a file that sources cleanly and then
# fails inside compose, refuse it here, where the message can say what to do.
env_kv_compose() {
  case ${2-} in
    *\'*)
      die "$1 contains a single quote (apostrophe), which docker compose cannot
read from an --env-file in any quoting form. Rename it in 1Password without the
apostrophe, or give the vault by UUID (\`op vault list\`) instead of by name." ;;
  esac
  printf "%s='%s'\n" "$1" "${2-}"
}

# Demand a live `op` session before any script shells out to op.
#
# A session is a variable in one shell (OP_SESSION_<account>), so it is NOT
# inherited by a process the operator did not launch from the signed-in shell,
# and it lapses after about 30 minutes idle. On a host with the 1Password
# desktop app each `op` call is approved transparently and none of this shows;
# on a headless host there is nothing to approve and no TTY to ask at, so a
# bare `op signin` just fails. Say what to do instead of letting `op read`
# fail opaquely halfway through an install.
require_op_session() {
  command -v op >/dev/null 2>&1 || die "the 1Password CLI (op) is not installed"
  local acct=${OP_ACCOUNT:-}
  if [ -n "$acct" ]; then
    op whoami --account "$acct" >/dev/null 2>&1 && return 0
  else
    op whoami >/dev/null 2>&1 && return 0
  fi
  die "op is not signed in${acct:+ for $acct}. In the shell you will run this from:

    eval \$(op signin${acct:+ --account $acct})

The session belongs to that shell alone, so run this script from it (a process
started from another shell, or by an agent, does not inherit it), and expect to
sign in again after about 30 minutes idle."
}

valid_instance() { [[ $1 =~ ^[a-z0-9][a-z0-9_-]{0,30}$ ]]; }

# --- talking to op about the Connect item -----------------------------------
#
# Two different addressing schemes, easily conflated:
#   `op read`      takes a secret reference, op://<vault>/<item>/<field>
#   `op item get`  takes a name or UUID plus --vault, and REFUSES op:// refs
#
# Names are also a poor key: they may contain spaces (secret references handle
# those badly) and they change. So resolve the operator's reference to UUIDs
# once and address everything by UUID afterwards.

op_ref_split() {
  local ref=${1#op://}
  [ "$ref" != "$1" ] || die "not an item reference (expected op://<vault>/<item>): $1"
  OP_REF_VAULT=${ref%%/*}
  OP_REF_ITEM=${ref#*/}
  [ -n "$OP_REF_VAULT" ] && [ -n "$OP_REF_ITEM" ] && [ "$OP_REF_ITEM" != "$ref" ] ||
    die "not an item reference (expected op://<vault>/<item>): $1"
}

# The item as JSON, resolved from an op:// reference. Name or UUID both work
# here because --vault scopes the lookup.
op_item_json() {
  op_ref_split "$1"
  op item get "$OP_REF_ITEM" --vault "$OP_REF_VAULT" --account "$OP_ACCOUNT" --format json
}

# The Connect credentials file's bytes on stdout, addressed by UUID.
#
# A DOCUMENT item — the one 1Password creates alongside the Connect server —
# holds the file as the item's own content, so `op document get` returns it. A
# file attached to a Secure Note or any other category comes from a secret
# reference instead. Try whichever the category implies, then the other, since
# an item's shape is not always what its category suggests.
op_read_credentials_file() {
  local itemid=$1 vaultid=$2 category=$3 name=${4:-1password-credentials.json}
  if [ "$category" = DOCUMENT ]; then
    op document get "$itemid" --vault "$vaultid" --account "$OP_ACCOUNT" 2>/dev/null && return 0
    op read "op://$vaultid/$itemid/$name" --account "$OP_ACCOUNT" 2>/dev/null && return 0
  else
    op read "op://$vaultid/$itemid/$name" --account "$OP_ACCOUNT" 2>/dev/null && return 0
    op document get "$itemid" --vault "$vaultid" --account "$OP_ACCOUNT" 2>/dev/null && return 0
  fi
  return 1
}

# The 1Password account and the item holding the Connect server's credentials.
# Non-secret (an op:// reference is not a secret); the values it names are read
# at the moment they are needed and never written to disk.
load_connect() {
  [ -f "$CONNECT_DIR/connect.env" ] ||
    die "no $CONNECT_DIR/connect.env: run op-gateway/scripts/connect-bootstrap.sh first"
  set -a; . "$CONNECT_DIR/connect.env"; set +a
  [ -n "${OP_ACCOUNT:-}" ] && [ -n "${OP_CONNECT_ITEM:-}" ] ||
    die "$CONNECT_DIR/connect.env must set OP_ACCOUNT and OP_CONNECT_ITEM"
}

load_instance() {
  INSTANCE=${1:-}
  [ -n "$INSTANCE" ] || die "usage: $0 <instance>"
  valid_instance "$INSTANCE" || die "instance name must match ^[a-z0-9][a-z0-9_-]{0,30}\$"
  DATA=$ROOT/data/op-gateway-$INSTANCE
  [ -f "$DATA/instance.env" ] || die "no $DATA/instance.env: run op-gateway/scripts/new-instance.sh $INSTANCE first"
  # instance.env holds paths and names only (KEY=value), no secrets.
  set -a; . "$DATA/instance.env"; set +a
}

# Sets KEY to value in the loaded instance's instance.env, replacing the line if
# there is one. The file is read by the shell and by `docker compose --env-file`,
# so the value is written with env_kv_compose. Replaced atomically, mode kept.
set_instance_env() {
  local key=$1 value=$2 f=$DATA/instance.env tmp
  tmp=$(mktemp "$f.XXXXXX")
  { grep -v "^$key=" "$f" || true; env_kv_compose "$key" "$value"; } > "$tmp"
  chmod --reference="$f" "$tmp"
  mv "$tmp" "$f"
}

# The OneCLI gateway CA certificate (public). Copies it from an existing
# instance, any running agent container, or the OneCLI container itself into $1
# unless it is already there.
ensure_ca() {
  local out=$1 src=${2:-}
  if [ -f "$out" ] && grep -q 'BEGIN CERTIFICATE' "$out"; then return 0; fi
  if [ -z "$src" ]; then
    for f in "$ROOT"/data/op-gateway-*/onecli-ca.pem "$CONNECT_DIR/onecli-ca.pem"; do
      [ -f "$f" ] && { src=$f; break; }
    done
  fi
  mkdir -p "$(dirname "$out")"
  if [ -n "$src" ]; then
    install -m 644 "$src" "$out"
  else
    local c onecli=${ONECLI_CONTAINER:-onecli}
    c=$(docker ps --format '{{.Names}}' | grep '^ncl-' | head -1 || true)
    if [ -n "$c" ]; then
      docker exec "$c" cat /tmp/onecli-gateway-ca.pem > "$out"
    elif docker exec "$onecli" test -f /app/data/gateway/ca.pem 2>/dev/null; then
      # A fresh install has no agent container yet: read the CA from OneCLI itself.
      docker exec "$onecli" cat /app/data/gateway/ca.pem > "$out"
    else
      die "no OneCLI CA found: pass --ca <pem>, start an agent container, or start OneCLI (container $onecli)"
    fi
    chmod 644 "$out"
  fi
  grep -q 'BEGIN CERTIFICATE' "$out" || die "$out is not a PEM certificate"
}
