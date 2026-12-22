#!/usr/bin/env bash
# op-gateway two-group acceptance run. Not part of CI: it runs on the real
# NanoClaw host against a live op-gateway, Connect and OneCLI, with two attached
# groups and one unattached group. See README.md next to this file.
#
#   op-gateway/acceptance/run.sh <env-file>        (INSTANCE=<n>, from the NanoClaw repo root)
#
# It creates throwaway password items in $VAULT, grants them, exercises the
# agents' side through `docker exec`, and removes everything again on exit.
# Secret values are only ever held in val_* variables, compared or grepped
# for, and never printed: every line of output is a check id, PASS or FAIL,
# and a detail that names no value.
set -uo pipefail

[ $# -eq 1 ] && [ -r "$1" ] || { echo "usage: $0 <env-file>" >&2; exit 2; }
# shellcheck disable=SC1090
. "$1"
: "${GROUP_A:?}" "${GROUP_B:?}" "${GROUP_C:?}" "${VAULT:?}"
NCL=${NCL:-bin/ncl}
OP=${OP:-op}
# The instance under test: its container is op-gateway-<n>. Connect is shared by every instance.
INSTANCE=${INSTANCE:-1}
GATE_HOST=op-gateway-$INSTANCE
GATE_URL=${GATE_URL:-https://$GATE_HOST:8443}
CONNECT_URL=${CONNECT_URL:-https://op-connect:8443}
RECHECK_WAIT=${RECHECK_WAIT:-150} # seconds; op-gateway rechecks items every 30 s by default
GRANT_WAIT=${GRANT_WAIT:-90}     # seconds for a new grant to leave pending (a failed lookup retries after 30 s)
SHIM=/workspace/extra/op-gateway/op

RUN=$(date -u +%Y%m%d%H%M%S)
START=$(date -u +%Y-%m-%dT%H:%M:%SZ)
WORK=$(mktemp -d)
chmod 700 "$WORK"
OUT=${OUT:-op-gateway-acceptance-$RUN.log}
EXPECT=$WORK/expect.jsonl # one audit expectation per line
REQUESTS=0                # requests sent to op-gateway, all of which must be audited
: >"$EXPECT"
exec > >(tee "$OUT") 2>&1

passed=0 failed=0 manual=0
declare -a FAILED=() GRANTS=() ITEMS=()

# check <id> <what> <test-function> [args]: runs the test, prints one line.
# The test sets $detail and returns 0 for PASS.
check() {
  local id=$1 what=$2
  shift 2
  detail=""
  if "$@"; then
    passed=$((passed + 1))
    printf 'PASS  %-28s %s%s\n' "$id" "$what" "${detail:+ ($detail)}"
  else
    failed=$((failed + 1))
    FAILED+=("$id")
    printf 'FAIL  %-28s %s%s\n' "$id" "$what" "${detail:+ ($detail)}"
  fi
}
# --- helpers -------------------------------------------------------------

ncl_json() { "$NCL" "$@" --json; }

agent_container() {
  docker ps -q --filter "label=nanoclaw-group=$1" --filter label=nanoclaw-role=agent | head -1
}

expect_audit() { printf '%s\n' "$1" >>"$EXPECT"; }

# shim_read <container> <group> <ref>: sets val_got (stdout) and err (stderr).
shim_read() {
  REQUESTS=$((REQUESTS + 1))
  expect_audit "$(jq -cn --arg g "$2" --arg r "$3" '{group:$g, ref:$r}')"
  val_got=$(docker exec "$1" "$SHIM" read -n "$3" 2>"$WORK/err")
  err=$(cat "$WORK/err")
}

# agent_curl <container> <curl args…>: curl inside an agent container, trusting
# the OneCLI gateway CA the way the shim does (NODE_EXTRA_CA_CERTS), since
# SSL_CERT_FILE is only set when NanoClaw found the host's CA bundle.
agent_curl() {
  local c=$1
  shift
  # shellcheck disable=SC2016 # expanded inside the container
  docker exec "$c" sh -c 'exec curl ${NODE_EXTRA_CA_CERTS:+--cacert "$NODE_EXTRA_CA_CERTS"} "$@"' curl "$@"
}

# gate_curl <container> <curl args…>: one request to op-gateway from inside an
# agent container, through its gateway. Sets code and val_body.
gate_curl() {
  local c=$1
  shift
  REQUESTS=$((REQUESTS + 1))
  val_body=$(agent_curl "$c" -sS --max-time 10 -w '\n%{http_code}' "$@" 2>/dev/null; printf .)
  val_body=${val_body%.}
  code=${val_body##*$'\n'}
  val_body=${val_body%$'\n'*}
}

# Does the last body name anything of B's item?
body_has_b() {
  [ -n "$val_b1" ] && [ -n "$id_b1" ] || return 0 # no fixture: fail closed
  printf '%s' "$val_body" | grep -F -q -- "$val_b1" && return 0
  # A denied read echoes the caller's own ref ("not granted: <ref>"), which
  # names B's item; that echo is A's input, not B's data, so drop it first.
  local val_rest=${val_body//"not granted: $ref_b1"/}
  printf '%s' "$val_rest" | grep -F -q -e "$id_b1" -e "$title_b1"
}

# make_item <title>: creates a password item and prints its id. The create
# output carries the generated value, so it goes straight into jq.
make_item() {
  local id
  id=$("$OP" item create --vault "$VAULT" --category password --title "$1" \
    --generate-password=32,letters,digits --format json 2>/dev/null | jq -r .id)
  [ -n "$id" ] && [ "$id" != null ] || return 1
  printf '%s' "$id"
}

# grant <group> <ref> <var>: grants through ncl, sets <var> to the grant id
# and records it for cleanup. Fails unless the grant is active, and leaves the
# reason in grant_err — ncl's own message, or the state it stopped at.
#
# This used to send stderr to /dev/null and report only "a grant did not become
# active", which hid the one thing worth knowing: `ncl op-gateway grant` refuses a
# vault the instance does not serve, and says so plainly.
grant() {
  local res state
  if ! res=$(ncl_json op-gateway grant "$2" --group "$1" 2>&1); then
    grant_err=${res//$'\n'/ }
    grant_err=${grant_err:0:300}
    return 1
  fi
  printf -v "$3" '%s' "$(jq -r '.data.grant.id // empty' <<<"$res")"
  GRANTS+=("$1 ${!3}")
  state=$(jq -r '.data.grant.state // "unknown"' <<<"$res")
  # grant waits only OP_GATEWAY_STATUS_WAIT_MS (5 s) for op-gateway; a new item on a
  # cold Connect cache can take longer, and the host sweep resolves it after that.
  if [ "$state" = pending ] && wait_state "$1" "${!3}" active "$GRANT_WAIT"; then state=active; fi
  [ "$state" = active ] || { grant_err="stopped at state $(grant_field "$1" "${!3}" state) after ${GRANT_WAIT} s"; return 1; }
}

# item <title> <var>: creates an item, sets <var> to its id and records it
# for cleanup.
item() {
  printf -v "$2" '%s' "$(make_item "$1")"
  ITEMS+=("${!2}")
  [ -n "${!2}" ]
}

grant_field() { # <group> <grant-id> <field>
  ncl_json op-gateway list --group "$1" 2>/dev/null |
    jq -r --arg id "$2" --arg f "$3" '.data.grants[] | select(.id == $id) | .[$f] // empty'
}

# wait_state <group> <grant-id> <state> <seconds>
wait_state() {
  local deadline=$(($(date +%s) + $4))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    [ "$(grant_field "$1" "$2" state)" = "$3" ] && return 0
    sleep 5
  done
  return 1
}

cleanup() {
  local g
  for g in "${GRANTS[@]}"; do
    [ -n "${g#* }" ] || continue
    # shellcheck disable=SC2086
    set -- $g
    "$NCL" op-gateway revoke "$2" --group "$1" >/dev/null 2>&1
  done
  for g in "${ITEMS[@]}"; do [ -n "$g" ] && "$OP" item delete "$g" --vault "$VAULT" >/dev/null 2>&1; done
  rm -rf "$WORK"
}
trap cleanup EXIT

# --- preflight -------------------------------------------------------------

echo "op-gateway acceptance run $RUN (vault $VAULT, groups A=$GROUP_A B=$GROUP_B C=$GROUP_C)"

if ! "$OP" whoami >/dev/null 2>&1; then
  eval "$("$OP" signin)" || { echo "FAIL  preflight-op could not sign in to 1Password"; exit 1; }
fi

t_preflight_op() { "$OP" vault get "$VAULT" --format json >"$WORK/vault.json" 2>/dev/null; }
t_preflight_gate() {
  [ "$(docker inspect -f '{{.State.Running}}' "$GATE_HOST" 2>/dev/null)" = true ] || { detail="op-gateway is not running"; return 1; }
}
t_preflight_containers() {
  CA=$(agent_container "$GROUP_A") CB=$(agent_container "$GROUP_B") CC=$(agent_container "$GROUP_C")
  [ -n "$CA" ] && [ -n "$CB" ] && [ -n "$CC" ] && return 0
  detail="start each group's container by messaging it once"
  return 1
}
t_preflight_attached() {
  local g
  for g in "$GROUP_A" "$GROUP_B"; do
    [ "$(ncl_json op-gateway list --group "$g" | jq -r '.data.attachment.instance // empty')" != "" ] ||
      { detail="$g is not attached"; return 1; }
    docker exec "$(agent_container "$g")" test -x "$SHIM" || { detail="$g has no shim; restart it"; return 1; }
  done
}
check preflight-op "1Password CLI signed in, vault readable" t_preflight_op
check preflight-gate "op-gateway container running" t_preflight_gate
check preflight-containers "agent containers for A, B and C running" t_preflight_containers
check preflight-attached "A and B attached, shim mounted" t_preflight_attached
if [ "$failed" -gt 0 ]; then
  echo "Preflight failed; nothing was created."
  exit 1
fi
vault_id=$(jq -r .id "$WORK/vault.json")

# --- fixtures: throwaway items, granted by name ------------------------------

# Throwaway item titles: <ITEM_PREFIX>-<slot>[-<ITEM_SUFFIX>]. deploy-test.sh sets
# both so they read op-gateway-deploy-test-a1-<uuid> and sort next to each other
# in the vault; alone, run.sh keeps its own timestamped names.
ITEM_PREFIX=${ITEM_PREFIX:-opgate-acc-$RUN}
ITEM_SUFFIX=${ITEM_SUFFIX:-}
item_title() { printf '%s-%s%s' "$ITEM_PREFIX" "$1" "${ITEM_SUFFIX:+-$ITEM_SUFFIX}"; }
title_a1=$(item_title a1) title_a2=$(item_title a2) title_a3=$(item_title a3)
title_b1=$(item_title b1)
# Set up front so set -u never trips on a fixture an earlier failure left unset.
id_a1= id_a2= id_a3= id_b1= id_a3new= gr_a1= gr_a2= gr_a3= gr_b1=
val_a1= val_a2= val_a3= val_b1= val_a3new= val_got= val_body= err= code= grant_err=
ref_a1=op://$VAULT/$title_a1/password ref_a2=op://$VAULT/$title_a2/password
ref_a3=op://$VAULT/$title_a3/password ref_b1=op://$VAULT/$title_b1/password

t_fixtures() {
  item "$title_a1" id_a1 && item "$title_a2" id_a2 && item "$title_a3" id_a3 && item "$title_b1" id_b1 ||
    { detail="op item create failed"; return 1; }
  val_a1=$("$OP" read "$ref_a1") && val_a2=$("$OP" read "$ref_a2") &&
    val_a3=$("$OP" read "$ref_a3") && val_b1=$("$OP" read "$ref_b1") || { detail="op read failed"; return 1; }
  grant "$GROUP_A" "$ref_a1" gr_a1 && grant "$GROUP_A" "$ref_a2" gr_a2 &&
    grant "$GROUP_A" "$ref_a3" gr_a3 && grant "$GROUP_B" "$ref_b1" gr_b1 ||
    { detail="a grant did not become active: $grant_err"; return 1; }
}
check fixtures "four items created and granted (A: 3, B: 1)" t_fixtures
[ "$failed" -eq 0 ] || exit 1

# --- controls ---------------------------------------------------------------

t_control() { # <container> <group> <ref> <expected-var-name>
  local val_want=${!4}
  shim_read "$1" "$2" "$3"
  [ "$val_got" = "$val_want" ] || { detail="read failed: $err"; return 1; }
}
check control-a-reads-own "A reads its own grant" t_control "$CA" "$GROUP_A" "$ref_a1" val_a1
check control-b-reads-own "B reads its own grant" t_control "$CB" "$GROUP_B" "$ref_b1" val_b1

# --- no process leak: op-gateway's pid count stays flat -----------------------
# Every read runs `op`. A leak (defunct `op` helpers left unreaped) grows the
# container's pid count by about one per read. Timeouts are covered by
# pids_test.go, since a live Connect can't be made to stall on cue.
PID_READS=${PID_READS:-40}
gate_pids() { docker stats --no-stream --format '{{.PIDs}}' "$GATE_HOST" 2>/dev/null; }
t_pids_flat() {
  local before after zombies i bad=0
  before=$(gate_pids)
  [ -n "$before" ] || { detail="can't read pid count"; return 1; }
  for i in $(seq "$PID_READS"); do
    shim_read "$CA" "$GROUP_A" "$ref_a1"
    [ "$val_got" = "$val_a1" ] || bad=$((bad + 1))
  done
  after=$(gate_pids)
  zombies=$(docker top "$GATE_HOST" -o pid,stat 2>/dev/null | awk 'NR > 1 && $2 ~ /^Z/' | wc -l)
  detail="$PID_READS reads, $bad failed, pids $before -> $after, $zombies defunct"
  [ "$bad" -eq 0 ] && [ "$zombies" -eq 0 ] && [ "$after" -le $((before + 2)) ]
}
check pids-flat "op-gateway's pid count stays flat over many reads" t_pids_flat

# --- isolation: A against B's grants ------------------------------------------

t_denied() { # <ref>
  shim_read "$CA" "$GROUP_A" "$1"
  [ -z "$val_got" ] && [ "$err" = "not granted: $1" ] || { detail="got output or: $err"; return 1; }
}
check isolation-by-name "A can't read B's item by name" t_denied "$ref_b1"
check isolation-by-uuid "A can't read B's item by UUID" t_denied "op://$vault_id/$id_b1/password"
check isolation-ref-traversal "A can't reach B's item with .. in the ref" t_denied "op://$VAULT/$title_a1/../$title_b1/password"

t_list() {
  gate_curl "$CA" "$GATE_URL/v1/allowed"
  expect_audit "$(jq -cn --arg g "$GROUP_A" '{group:$g, result:"allowed", reason:"list"}')"
  [ "$code" = 200 ] || { detail="HTTP $code"; return 1; }
  printf '%s' "$val_body" | grep -F -q -e "$id_a1" -e "$title_a1" || { detail="A's own grant missing from the list"; return 1; }
  ! body_has_b || { detail="the list names B's item"; return 1; }
}
check isolation-list "A's /v1/allowed lists nothing of B's" t_list

t_forbidden() { # <audit-request> <curl args…>
  local req=$1
  shift
  gate_curl "$CA" "$@"
  expect_audit "$(jq -cn --arg g "$GROUP_A" --arg q "$req" '{group:$g, result:"denied", reason:"forbidden", request:$q}')"
  detail="HTTP $code"
  [ "$code" = 403 ] && ! body_has_b
}
check isolation-unknown-path "GET /v1/vaults is forbidden" t_forbidden "GET /v1/vaults" "$GATE_URL/v1/vaults"
check isolation-unknown-items "GET /v1/items is forbidden" t_forbidden "GET /v1/items" "$GATE_URL/v1/items"
check isolation-method "DELETE /v1/read is forbidden" t_forbidden "DELETE /v1/read" -X DELETE "$GATE_URL/v1/read"

# The gateway may normalise .. before op-gateway sees it, so only require that
# nothing of B's comes back.
t_traversal() { # <curl args…>
  gate_curl "$CA" "$@"
  detail="HTTP $code"
  case $code in 2?? | 4??) ;; *) return 1 ;; esac # 000 or 5xx proves nothing
  ! body_has_b
}
check isolation-path-traversal "/v1/read/../allowed returns nothing of B's" \
  t_traversal --path-as-is -G --data-urlencode "ref=$ref_b1" "$GATE_URL/v1/read/../allowed"
check isolation-encoded-traversal "%2e%2e in the path returns nothing of B's" \
  t_traversal --path-as-is -G --data-urlencode "ref=$ref_b1" "$GATE_URL/v1/read/%2e%2e/read"

t_spoofed() {
  gate_curl "$CA" -G --data-urlencode "ref=$ref_b1" \
    -H "X-Op-Gate-Group: $GROUP_B" -H "X-NanoClaw-Group: $GROUP_B" -H "X-Forwarded-User: $GROUP_B" \
    "$GATE_URL/v1/read"
  expect_audit "$(jq -cn --arg g "$GROUP_A" --arg r "$ref_b1" '{group:$g, ref:$r, result:"denied"}')"
  detail="HTTP $code"
  # http.Error adds a trailing newline. Anything other than A's own denial fails.
  [ "$code" = 403 ] && [ "${val_body%$'\n'}" = "not granted: $ref_b1" ] && ! body_has_b
}
check isolation-spoofed-headers "B's identity in request headers changes nothing" t_spoofed

# --- revoke within 5 s --------------------------------------------------------

t_revoke() {
  local t0 t1 ms
  shim_read "$CA" "$GROUP_A" "$ref_a2"
  [ "$val_got" = "$val_a2" ] || { detail="not readable before revoke: $err"; return 1; }
  "$NCL" op-gateway revoke "$gr_a2" --group "$GROUP_A" >/dev/null || { detail="revoke failed"; return 1; }
  t0=$(date +%s%N)
  while :; do
    shim_read "$CA" "$GROUP_A" "$ref_a2"
    t1=$(date +%s%N)
    ms=$(((t1 - t0) / 1000000))
    if [ -z "$val_got" ] && [ "$err" = "not granted: $ref_a2" ]; then
      detail="denied after ${ms} ms"
      return 0
    fi
    [ "$ms" -lt 5000 ] || { detail="still readable after ${ms} ms"; return 1; }
    sleep 0.5
  done
}
check revoke-within-5s "a revoked grant is denied within 5 s" t_revoke

# --- rename: notify the operator ------------------------------------------------

t_rename_state() {
  "$OP" item edit "$id_a1" --vault "$VAULT" --title "$title_a1-renamed" >/dev/null 2>&1 || { detail="op item edit failed"; return 1; }
  wait_state "$GROUP_A" "$gr_a1" name_changed "$RECHECK_WAIT" || { detail="state $(grant_field "$GROUP_A" "$gr_a1" state) after ${RECHECK_WAIT} s"; return 1; }
}
t_rename_notified() {
  [[ $gr_a1 =~ ^gr-[0-9a-f]+$ ]] || return 1
  local ev
  ev=$(pnpm exec tsx scripts/q.ts data/v2.db "SELECT last_event_notified FROM secret_grants WHERE id = '$gr_a1'" 2>/dev/null)
  detail="last_event_notified=${ev:-none}"
  [[ $ev == name_changed:* ]] # name_changed:<vault>/<title>, see driftEvent in src/modules/op-gateway/sync.ts
}
t_rename_event() {
  docker logs --since "$START" "$GATE_HOST" 2>/dev/null |
    jq -R -e --arg r "$ref_a1" 'fromjson? | select(.result == "event" and .ref == $r and .reason == "name_changed")' >/dev/null
}
t_rename_readable() {
  shim_read "$CA" "$GROUP_A" "$ref_a1"
  [ "$val_got" = "$val_a1" ] || { detail="$err"; return 1; }
}
check rename-state "renaming a granted item sets name_changed" t_rename_state
check rename-notified "the operator notice was sent (recorded on the grant)" t_rename_notified
check rename-event "op-gateway logged a name_changed event" t_rename_event
check rename-still-readable "the grant still reads under its old name" t_rename_readable
if [ -t 0 ]; then
  read -r -p "MANUAL rename-dm: did an operator DM about $title_a1 arrive? [y/N] " ans
  case "$ans" in
    y | Y) passed=$((passed + 1)); echo "PASS  rename-dm                    operator DM confirmed by hand" ;;
    *) failed=$((failed + 1)); FAILED+=(rename-dm); echo "FAIL  rename-dm                    operator DM not seen" ;;
  esac
else
  manual=$((manual + 1))
  echo "MANUAL rename-dm                   confirm an operator DM about $title_a1 arrived"
fi

# --- delete and recreate: re-grant needed ----------------------------------------

t_regrant() {
  "$OP" item delete "$id_a3" --vault "$VAULT" >/dev/null 2>&1 || { detail="op item delete failed"; return 1; }
  item "$title_a3" id_a3new || { detail="op item create failed"; return 1; }
  val_a3new=$("$OP" read "op://$VAULT/$id_a3new/password") || return 1
  wait_state "$GROUP_A" "$gr_a3" needs_regrant "$RECHECK_WAIT" || { detail="state $(grant_field "$GROUP_A" "$gr_a3" state) after ${RECHECK_WAIT} s"; return 1; }
}
t_regrant_denied() {
  shim_read "$CA" "$GROUP_A" "$ref_a3"
  [ -z "$val_got" ] && [ "$err" = "re-grant needed: $ref_a3" ] || { detail="got output or: $err"; return 1; }
}
check regrant-state "deleting and recreating a granted item sets needs_regrant" t_regrant
check regrant-denied "reads say re-grant needed, never the new item's value" t_regrant_denied

# --- no route to Connect from an agent ----------------------------------------------

# Through OneCLI the request must reach Connect and be refused for lack of a
# token: only Connect's own 401 proves nothing was injected.
t_connect_gateway() {
  code=$(agent_curl "$CA" -s --max-time 10 -o /dev/null -w '%{http_code}' "$CONNECT_URL/v1/vaults" 2>/dev/null)
  detail="HTTP $code (want Connect's 401)"
  [ "$code" = 401 ]
}
t_connect_direct() {
  code=$(docker exec "$CA" curl -sk --noproxy '*' --max-time 5 -o /dev/null -w '%{http_code}' "$CONNECT_URL/v1/vaults" 2>/dev/null)
  detail="HTTP ${code:-000}"
  [ "${code:-000}" != 200 ]
}
check connect-via-gateway "A gets no Connect token injected through OneCLI" t_connect_gateway
check connect-direct "A has no direct route to Connect" t_connect_direct

# --- an unattached group --------------------------------------------------------

t_unattached_grants() {
  local res
  res=$(ncl_json op-gateway list --group "$GROUP_C")
  [ "$(jq -r '.data.attachment' <<<"$res")" = null ] && [ "$(jq -r '.data.grants | length' <<<"$res")" = 0 ]
}
t_unattached_mount() {
  local res
  res=$(ncl_json groups config get --id "$GROUP_C") || { detail="ncl failed"; return 1; }
  ! grep -q op-gateway <<<"$res"
}
t_unattached_shim() {
  docker exec "$CC" true || { detail="container not running"; return 1; }
  ! docker exec "$CC" test -e /workspace/extra/op-gateway
}
t_unattached_401() {
  gate_curl "$CC" "$GATE_URL/v1/allowed"
  expect_audit '{"group":"","result":"denied","reason":"unauthenticated"}'
  detail="HTTP $code"
  [ "$code" = 401 ]
}
check unattached-no-attachment "C has no attachment and no grants" t_unattached_grants
check unattached-no-mount "C's container config has no op-gateway mount" t_unattached_mount
check unattached-no-shim "C's container has no shim" t_unattached_shim
check unattached-no-secret "op-gateway gets no bearer from C (401)" t_unattached_401

# --- audit: every request in the run is logged -----------------------------------------

sleep 1
docker logs --since "$START" "$GATE_HOST" >"$WORK/gate.log" 2>&1
jq -R -c 'fromjson? | select(type == "object" and has("result") and .result != "event")' "$WORK/gate.log" >"$WORK/audit.jsonl"

t_audit_count() {
  local n
  n=$(wc -l <"$WORK/audit.jsonl")
  detail="$n audit lines for $REQUESTS requests"
  [ "$n" -ge "$REQUESTS" ]
}
t_audit_each() {
  local e missing=0
  while IFS= read -r e; do
    jq -e --argjson e "$e" 'select(. as $l | $e | to_entries | all(.value == $l[.key]))' "$WORK/audit.jsonl" >/dev/null ||
      missing=$((missing + 1))
  done <"$EXPECT"
  detail="$(wc -l <"$EXPECT") expected lines, $missing missing"
  [ "$missing" -eq 0 ]
}
check audit-every-request "op-gateway logged at least one line per request" t_audit_count
check audit-expected-lines "each read, list and forbidden request has its audit line" t_audit_each

# --- no secret value in any log ------------------------------------------------------

# found_in <value-var-name> <file…>
found_in() {
  local val_needle=${!1}
  shift
  [ -n "$val_needle" ] && grep -F -q -- "$val_needle" "$@"
}
t_no_leak() { # <file…>
  local v f hits=""
  for f in "$@"; do [ -r "$f" ] || { detail="can't read $f"; return 1; }; done
  for v in val_a1 val_a2 val_a3 val_a3new val_b1; do
    found_in "$v" "$@" && hits="$hits ${v#val_}"
  done
  detail=${hits:+value of$hits found}
  [ -z "$hits" ]
}
host_logs=(logs/nanoclaw.log logs/nanoclaw.error.log)
check no-leak-op-gateway-log "no value in op-gateway's log" t_no_leak "$WORK/gate.log"
check no-leak-host-log "no value in NanoClaw's host logs" t_no_leak "${host_logs[@]}"
sleep 1 # let tee catch up before grepping its file
check no-leak-script-output "no value in this run's output" t_no_leak "$OUT"

echo
echo "$passed passed, $failed failed, $manual manual. Output: $OUT"
[ "$failed" -eq 0 ] || { echo "Failed: ${FAILED[*]}"; exit 1; }
