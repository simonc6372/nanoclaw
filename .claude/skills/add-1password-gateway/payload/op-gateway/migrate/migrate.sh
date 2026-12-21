#!/usr/bin/env bash
# Moves agent groups wired with the older per-group pattern (one vault, one
# Connect token and the real `op` per group) onto one op-gateway instance. Run it
# on the NanoClaw host, from the repo root. See README.md next to this file.
#
#   op-gateway/migrate/migrate.sh plan    <env-file>   read-only: what would change
#   op-gateway/migrate/migrate.sh grant   <env-file>   attach each group, grant its vault's items
#   op-gateway/migrate/migrate.sh verify  <env-file>   after restarting the groups: reads and isolation
#   op-gateway/migrate/migrate.sh retired <env-file>   after the manual retire steps: nothing old is left
#
# This script never revokes, deletes or unmounts anything. Retiring the old
# wiring is a manual step (README.md) because it can't be undone.
# Secret values are only ever held in val_* variables, compared, and never
# printed: every line of output is a check id, PASS or FAIL, and a detail.
set -uo pipefail

usage() { echo "usage: $0 plan|grant|verify|retired <env-file>" >&2; exit 2; }
[ $# -eq 2 ] && [ -r "$2" ] || usage
MODE=$1
case $MODE in plan | grant | verify | retired) ;; *) usage ;; esac
# shellcheck disable=SC1090
. "$2"
# MIGRATE="<group-id>=<vault name> <group-id>=<vault name> …"
: "${INSTANCE:?}" "${MIGRATE:?}"
NCL=${NCL:-bin/ncl}
OP=${OP:-op}
INSTANCES_FILE=${INSTANCES_FILE:-$HOME/.config/nanoclaw/op-gateway-instances.json}
CONNECT_URL=${CONNECT_URL:-https://op-connect:8443}
# For `retired`: OLD="<group-id>=<connect token id>,<onecli secret id> …", the
# wiring being retired, and the Connect server the tokens were minted on.
OLD=${OLD:-} CONNECT_SERVER=${CONNECT_SERVER:-}
SHIM=/workspace/extra/op-gateway/op

WORK=$(mktemp -d)
chmod 700 "$WORK"
trap 'rm -rf "$WORK"' EXIT

passed=0 failed=0
# Parsed once: GROUP_IDS[i] migrates with VAULTS[i]. A vault name is used in
# refs and file names, so it may not hold a space or a slash.
declare -a GROUP_IDS=() VAULTS=() pairs=()
read -r -a pairs <<<"$MIGRATE"
for pair in "${pairs[@]}"; do
  case $pair in
    *=*/* | =* | *=) echo "MIGRATE: bad entry \"$pair\" (want <group-id>=<vault name>, no / in the name)" >&2; exit 2 ;;
    *=*) GROUP_IDS+=("${pair%%=*}") VAULTS+=("${pair#*=}") ;;
    *) echo "MIGRATE: bad entry \"$pair\"" >&2; exit 2 ;;
  esac
done
declare -A READ_OK=() # vaults whose every probe ref was read: the isolation set is complete

check() {
  local id=$1 what=$2
  shift 2
  detail=""
  if "$@"; then
    passed=$((passed + 1))
    printf 'PASS  %-34s %s%s\n' "$id" "$what" "${detail:+ ($detail)}"
  else
    failed=$((failed + 1))
    printf 'FAIL  %-34s %s%s\n' "$id" "$what" "${detail:+ ($detail)}"
    return 1
  fi
}

finish() {
  echo "$MODE: $passed passed, $failed failed"
  [ "$failed" -eq 0 ]
  exit $?
}

# --- helpers -------------------------------------------------------------

ncl_json() { "$NCL" "$@" --json; }

agent_container() {
  docker ps -q --filter "label=nanoclaw-group=$1" --filter label=nanoclaw-role=agent | head -1
}

agent_curl() {
  local c=$1
  shift
  # shellcheck disable=SC2016 # expanded inside the container
  docker exec "$c" sh -c 'exec curl ${NODE_EXTRA_CA_CERTS:+--cacert "$NODE_EXTRA_CA_CERTS"} "$@"' curl "$@"
}

slug() { printf '%s' "${1#"${VAULT_PREFIX:-}"}"; } # a short label for check ids

# items <vault>: writes "<uuid>\t<title>" lines to $WORK/<vault>.items.
items() {
  "$OP" item list --vault "$1" --format json 2>/dev/null | jq -r '.[] | [.id, .title] | @tsv' >"$WORK/$1.items"
}

# probe_ref <vault> <item uuid>: prints a reference to one field of the item
# that has a value, by vault name, item title and field label: the form the
# agents use today. jq sees the item JSON but prints only names.
probe_ref() {
  local title
  title=$(awk -F'\t' -v id="$2" '$1 == id { print $2 }' "$WORK/$1.items")
  "$OP" item get "$2" --vault "$1" --format json 2>/dev/null | jq -r --arg v "$1" --arg t "$title" '
    [.fields[]? | select((.value // "") != "" and (.label // "") != "")] as $f
    | [$f[] | .label] as $labels
    | [$f[] | select(.label as $l | ($labels | map(select(. == $l)) | length) == 1)][0].label // empty
    | "op://\($v)/\($t)/\(.)"' 2>/dev/null # a jq error could quote the item
}

grants_json() { ncl_json secrets list --group "$1" 2>/dev/null; }

# --- checks --------------------------------------------------------------

t_signed_in() {
  "$OP" whoami >/dev/null 2>&1 && return 0
  eval "$("$OP" signin)"
  "$OP" whoami >/dev/null 2>&1 || { detail="export OP_ACCOUNT=<account> and sign in to 1Password"; return 1; }
}

t_instance() {
  [ -r "$INSTANCES_FILE" ] || { detail="$INSTANCES_FILE missing"; return 1; }
  jq -e --arg n "$INSTANCE" '.instances[] | select(.name == $n)' "$INSTANCES_FILE" >"$WORK/instance.json" 2>/dev/null ||
    { detail="instance $INSTANCE not registered"; return 1; }
  local name
  name=${OP_GATEWAY_CONTAINER:-$(jq -r '.hostname' "$WORK/instance.json")}
  [ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null)" = true ] ||
    { detail="container $name is not running (set OP_GATEWAY_CONTAINER if it is named otherwise)"; return 1; }
}

# The vault is readable on the host, its titles are unique (a grant by name
# would be ambiguous otherwise), and the instance serves it by name and UUID.
t_vault() {
  local vault=$1 id dups
  id=$("$OP" vault get "$vault" --format json 2>/dev/null | jq -r '.id // empty')
  [ -n "$id" ] || { detail="host op can't read vault $vault"; return 1; }
  items "$vault" || { detail="can't list items"; return 1; }
  dups=$(cut -f2 "$WORK/$vault.items" | sort | uniq -d | wc -l)
  [ "$dups" -eq 0 ] || { detail="$dups duplicate item titles; grant those by UUID by hand"; return 1; }
  jq -e --arg n "$vault" --arg u "$id" '(.vaults | index($n)) and (.vaults | index($u))' "$WORK/instance.json" >/dev/null ||
    { detail="add both \"$vault\" and \"$id\" to the instance's vaults (RUNBOOK: Add a vault)"; return 1; }
  detail="$(wc -l <"$WORK/$vault.items") items"
}

attached_instance() { grants_json "$1" | jq -r '.data.attachment.instance // empty'; }

# items_file <vault>: the item list t_vault wrote; fails the check if it didn't.
items_file() {
  [ -r "$WORK/$1.items" ] || { detail="vault check failed"; return 1; }
  printf '%s' "$WORK/$1.items"
}

# The group is unattached, or attached to this instance (a re-run).
t_attachable() {
  local at
  at=$(attached_instance "$1")
  [ -z "$at" ] || [ "$at" = "$INSTANCE" ] || { detail="attached to $at"; return 1; }
  detail=${at:+already attached}
  detail=${detail:-will attach}
}

t_attach() {
  [ "$(attached_instance "$1")" = "$INSTANCE" ] && { detail="already attached"; return 0; }
  ncl_json secrets attach --group "$1" --instance "$INSTANCE" >/dev/null 2>"$WORK/err" ||
    { detail=$(head -1 "$WORK/err"); return 1; }
  detail="restart the group before verify"
}

# Grants every item of the vault by vault name and item title, so the
# references the agent already uses keep working. An item that already has
# this exact grant is skipped if it is active, and fails the check otherwise
# (a field-level grant of the same item doesn't count: it reads one field).
t_grant_items() {
  local group=$1 vault=$2 list id title ref state n=0 skipped=0
  list=$(items_file "$vault") || return 1
  grants_json "$group" >"$WORK/grants.json"
  while IFS=$'\t' read -r id title; do
    ref="op://$vault/$title"
    state=$(jq -r --arg r "$ref" '[.data.grants[] | select(.ref == $r) | .state][0] // empty' "$WORK/grants.json")
    if [ "$state" = active ]; then
      skipped=$((skipped + 1))
      continue
    elif [ -n "$state" ]; then
      detail="$ref is already granted but $state; revoke it and re-run"
      return 1
    fi
    state=$(ncl_json secrets grant "$ref" --group "$group" 2>"$WORK/err" | jq -r '.data.grant.state // empty')
    [ "$state" = active ] || { detail="$ref: ${state:-$(head -1 "$WORK/err")}"; return 1; }
    n=$((n + 1))
  done <"$list"
  detail="$n granted, $skipped already granted"
}

# The group's container runs the shim. Sets AGENT_C for the checks after it.
t_shim() {
  AGENT_C=$(agent_container "$1")
  [ -n "$AGENT_C" ] || { detail="no running container; message the group once"; return 1; }
  docker exec "$AGENT_C" test -x "$SHIM" || { detail="no shim; restart the group"; return 1; }
}

# Every item reads through the shim, by the reference the agent uses today,
# and returns the same value the host reads. Only when all of them do is the
# vault's ref list complete enough to test the other groups' isolation with.
t_reads_own() {
  local vault=$1 list id title ref n=0 none=0 val_host val_got
  list=$(items_file "$vault") || return 1
  : >"$WORK/$vault.refs"
  while IFS=$'\t' read -r id title; do
    ref=$(probe_ref "$vault" "$id")
    # An item with no uniquely labelled value has nothing to read by name.
    [ -n "$ref" ] || { none=$((none + 1)); continue; }
    printf '%s\n' "$ref" >>"$WORK/$vault.refs"
    val_host=$("$OP" read -n "$ref" 2>/dev/null)
    val_got=$(docker exec "$AGENT_C" "$SHIM" read -n "$ref" 2>"$WORK/err")
    [ -n "$val_got" ] && [ "$val_got" = "$val_host" ] || { detail="$ref: $(head -1 "$WORK/err")"; return 1; }
    n=$((n + 1))
  done <"$list"
  READ_OK[$vault]=1
  detail="$n items read"
  [ "$none" -eq 0 ] || detail="$detail; $none with no uniquely labelled field not checked"
}

# The group can't read any item of another migrated group's vault.
t_isolated() {
  local other=$1 ref val_got n=0
  [ -n "${READ_OK[$other]:-}" ] || { detail="reads-own failed for $other, so its refs are incomplete"; return 1; }
  while read -r ref; do
    val_got=$(docker exec "$AGENT_C" "$SHIM" read -n "$ref" 2>"$WORK/err")
    [ -z "$val_got" ] && grep -q 'not granted' "$WORK/err" || { detail="$ref was not refused"; return 1; }
    n=$((n + 1))
  done <"$WORK/$other.refs"
  detail="$n refs refused"
}

# Through OneCLI the request reaches Connect and is refused for lack of a
# token: only Connect's own 401 proves nothing was injected.
t_no_connect_token() {
  local code
  code=$(agent_curl "$AGENT_C" -s -o /dev/null -w '%{http_code}' --max-time 10 "$CONNECT_URL/v1/vaults" 2>/dev/null)
  detail="HTTP ${code:-000} (want Connect's 401)"
  [ "$code" = 401 ]
}

# Bypassing the proxy, the group gets no answer from Connect.
t_connect_direct() {
  local code
  code=$(docker exec "$AGENT_C" curl -sk --noproxy '*' --max-time 5 -o /dev/null -w '%{http_code}' "$CONNECT_URL/v1/vaults" 2>/dev/null)
  detail="HTTP ${code:-000}"
  [ "${code:-000}" != 200 ]
}

# No op, op.bin or op.pre-* file or symlink under /workspace/extra, except the shim.
t_no_real_op() {
  local found
  # A byte-identical copy of the shim (e.g. the same dir mounted twice) is not a real op.
  found=$(docker exec "$AGENT_C" sh -c '
    find /workspace/extra \( -name op -o -name op.bin -o -name "op.pre-*" \) \( -type f -o -type l \) ! -path "$1" |
      while read -r f; do cmp -s "$f" "$1" || echo "$f"; done' sh "$SHIM" 2>/dev/null | tr '\n' ' ')
  [ -z "$found" ] || { detail="still mounted: $found"; return 1; }
}

t_instructions() {
  local folder f
  folder=$(ncl_json groups get --id "$1" 2>/dev/null | jq -r '.data.folder // empty')
  f=groups/$folder/instructions.prepend.md
  [ -n "$folder" ] && [ -r "$f" ] || { detail="can't read $f"; return 1; }
  grep -q '<!-- BEGIN op-gateway -->' "$f" || { detail="no op-gateway block; run swap-instructions.sh"; return 1; }
  ! grep -q '<!-- BEGIN op-references' "$f" || { detail="old op-references block still there"; return 1; }
}

# old_of <group>: prints "<connect token id>,<onecli secret id>" from OLD.
old_of() {
  local pair
  for pair in $OLD; do [ "${pair%%=*}" = "$1" ] && { printf '%s' "${pair#*=}"; return 0; }; done
  return 1
}

# The group's old Connect token is gone from 1Password.
t_token_revoked() {
  local old token
  old=$(old_of "$1") || { detail="set OLD for $1"; return 1; }
  token=${old%%,*}
  [ -n "$CONNECT_SERVER" ] || { detail="set CONNECT_SERVER"; return 1; }
  "$OP" connect token list --server "$CONNECT_SERVER" --format json 2>/dev/null >"$WORK/tokens.json" ||
    { detail="can't list tokens on $CONNECT_SERVER"; return 1; }
  # A deleted token stays in the list with state REVOKED.
  ! jq -e --arg t "$token" '.[] | select(.id == $t and ((.state // "") | ascii_upcase) != "REVOKED")' "$WORK/tokens.json" >/dev/null ||
    { detail="token $token is not revoked"; return 1; }
}

# The group's old Connect-token secret is gone from OneCLI. Only ids are read.
t_secret_deleted() {
  local old secret
  old=$(old_of "$1") || { detail="set OLD for $1"; return 1; }
  secret=${old#*,}
  onecli secrets list --max 0 2>/dev/null >"$WORK/secrets.json" || { detail="can't list OneCLI secrets"; return 1; }
  ! jq -e --arg s "$secret" '[.. | objects | .id? | strings] | index($s)' "$WORK/secrets.json" >/dev/null ||
    { detail="secret $secret still exists"; return 1; }
}

# --- run -----------------------------------------------------------------

echo "op-gateway migration $MODE: instance $INSTANCE, groups ${GROUP_IDS[*]}"
check preflight-op "1Password CLI signed in" t_signed_in
check preflight-instance "instance registered, op-gateway running" t_instance
[ "$failed" -eq 0 ] || finish

# Per group; a failed check skips that group's later checks.
for i in "${!GROUP_IDS[@]}"; do
  group=${GROUP_IDS[$i]} vault=${VAULTS[$i]}
  s=$(slug "$vault")
  check "vault-$s" "$vault readable, unique titles, served by $INSTANCE" t_vault "$vault" || continue
  case $MODE in
    plan) check "attachable-$s" "$group free to attach to $INSTANCE" t_attachable "$group" ;;
    grant)
      check "attach-$s" "$group attached to $INSTANCE" t_attach "$group" &&
        check "grant-$s" "every item of $vault granted to $group" t_grant_items "$group" "$vault"
      ;;
    verify | retired)
      check "shim-$s" "$group runs the op-gateway shim" t_shim "$group" &&
        check "reads-own-$s" "$group reads every item of $vault by its usual ref" t_reads_own "$vault"
      ;;
  esac
done

if [ "$MODE" = verify ] || [ "$MODE" = retired ]; then
  for i in "${!GROUP_IDS[@]}"; do
    group=${GROUP_IDS[$i]} vault=${VAULTS[$i]}
    s=$(slug "$vault")
    AGENT_C=$(agent_container "$group")
    [ -n "$AGENT_C" ] || continue # shim-$s already failed
    for other in "${VAULTS[@]}"; do
      [ "$other" = "$vault" ] || check "isolated-$s-from-$(slug "$other")" "$group can't read $other" t_isolated "$other"
    done
    check "no-connect-direct-$s" "$group has no direct route to Connect" t_connect_direct
    if [ "$MODE" = retired ]; then
      check "no-connect-token-$s" "$group gets no Connect token from OneCLI" t_no_connect_token
      check "token-revoked-$s" "$group's old Connect token is revoked" t_token_revoked "$group"
      check "secret-deleted-$s" "$group's old OneCLI secret is deleted" t_secret_deleted "$group"
      check "no-real-op-$s" "$group has no real op mounted" t_no_real_op
      check "instructions-$s" "$group's instructions use the op-gateway block" t_instructions "$group"
    fi
  done
fi
finish
