#!/usr/bin/env bash
# Fully automated op-gateway deployment test.
#
#   op-gateway/acceptance/deploy-test.sh --vault <vault> [--instance <n>] [options]
#   op-gateway/acceptance/deploy-test.sh --cleanup [--run <uuid>]
#   op-gateway/acceptance/deploy-test.sh --list
#
# acceptance/run.sh checks the system but assumes the hard part is already done:
# two attached agent groups and one unattached one, each with a running
# container. This builds that, runs it, and takes it down again.
#
# The order is: create the groups, wire each to a cli chat, start a container
# for each (which is what gives the group its OneCLI agent), attach two of them,
# then restart those two so the shim mount reaches a live container. Attaching
# before a group has ever run fails with "OneCLI agent <id> not found".
#
# Everything it creates carries one run UUID (from `uuid`, or `uuidgen`):
#   agent groups + their folders   op-gateway-deploy-test-<a|b|c>-<uuid>
#   messaging groups on cli/       the same names, so one grep finds the lot
#   1Password items                op-gateway-deploy-test-<slot>-<uuid>
#
# A run that passes removes all of it. A run that FAILS leaves every artifact
# in place to be looked at, and prints the --cleanup line that removes them.
# The manifest under data/op-gateway-acceptance/<uuid>/ records what exists, so
# cleanup works after a crash, a reboot, or in another shell. It sits under
# data/ because that is gitignored and is where NanoClaw keeps run state.
#
# Questions are asked once, before anything is created. After that it does not
# stop: run.sh's one manual check (rename-dm) is left to its non-interactive
# path, where it prints MANUAL rather than blocking — rename-notified checks the
# same thing from the grant record.
#
# It never prints a secret value; neither does run.sh (see its README).
set -uo pipefail

# Print the header comment block, however long it is, so the two cannot drift.
usage() {
  awk 'NR > 1 { if ($0 !~ /^#/) exit; sub(/^# ?/, ""); print }' "$0"
  cat <<'OPTS'

Options:
  --vault <name|uuid>   the vault this instance's Connect token can read (asked if absent)
  --instance <n>        op-gateway instance to test (default 1)
  --account <acct>      1Password account for `op signin`, when not signed in already
  --skip-acceptance     set the groups up and stop, leaving them for a manual run.sh
  --keep                do not clean up even when the run passes
  --cleanup [--run <u>] remove one run's artifacts (the only argument you need after a failure)
  --list                show recorded runs
OPTS
  exit "${1:-2}"
}

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$ROOT" || exit 1
RUNS_DIR=data/op-gateway-acceptance
NCL=${NCL:-bin/ncl}
OP=${OP:-op}
ONECLI=${ONECLI:-$(command -v onecli || echo "$HOME/.local/bin/onecli")}

instance=1 vault="" account="" run_id="" mode=run keep=0 skip_acceptance=0
while [ $# -gt 0 ]; do
  case "$1" in
    --vault) vault=${2:?}; shift 2 ;;
    --instance) instance=${2:?}; shift 2 ;;
    --account) account=${2:?}; shift 2 ;;
    --run) run_id=${2:?}; shift 2 ;;
    --cleanup) mode=cleanup; shift ;;
    --list) mode=list; shift ;;
    --keep) keep=1; shift ;;
    --skip-acceptance) skip_acceptance=1; shift ;;
    -h | --help) usage 0 ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done

say()  { printf '%s\n' "$*"; }
step() { printf '\n== %s\n' "$*"; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }

ncl_json() { "$NCL" "$@" --json; }
jqr() { jq -r "$1" 2>/dev/null; }

# ---------------------------------------------------------------- manifest --
# One JSON file per run, written after every create, so cleanup never has to
# guess. Ordered newest-last within each kind; cleanup walks kinds in FK order.
manifest() { printf '%s/%s/manifest.json' "$RUNS_DIR" "$1"; }

record() { # <kind> <value>
  local m; m=$(manifest "$RUN")
  local tmp="$m.tmp"
  jq --arg k "$1" --arg v "$2" '.[$k] += [$v]' <"$m" >"$tmp" && mv "$tmp" "$m"
}

# ----------------------------------------------------------------- cleanup --
# Undo one run from its manifest. Every step tolerates an already-absent
# object, so cleanup is safe to re-run and safe after a partial create.
cleanup_run() { # <uuid>
  local id=$1 m; m=$(manifest "$id")
  [ -f "$m" ] || die "no manifest for run $id (try --list)"
  local vault_c; vault_c=$(jqr '.vault // empty' <"$m")
  local inst_c;  inst_c=$(jqr '.instance // "1"' <"$m")
  say "cleaning up run $id"

  # Items first: they are the only thing that outlives this checkout.
  #
  # run.sh creates and deletes its own items under its own EXIT trap, so in the
  # ordinary case there is nothing here. This exists for the case that trap
  # cannot cover — run.sh killed outright, or the host going down mid-run — so
  # it sweeps by title as well as by any id the manifest holds. Titles are
  # deterministic (<prefix>-<slot>-<run uuid>), which is what makes the sweep
  # safe: it can only match items this run would have made.
  local it
  while IFS= read -r it; do
    [ -n "$it" ] || continue
    if "$OP" item delete "$it" --vault "$vault_c" >/dev/null 2>&1; then
      say "  deleted item $it"
    else
      say "  item $it already gone (or op cannot reach it)"
    fi
  done < <(jqr '.items[]? // empty' <"$m")

  local swept=0
  while IFS= read -r it; do
    [ -n "$it" ] || continue
    "$OP" item delete "${it%% *}" --vault "$vault_c" >/dev/null 2>&1 &&
      { say "  swept leftover item ${it#* }"; swept=$((swept + 1)); }
  done < <("$OP" item list --vault "$vault_c" --format json 2>/dev/null |
    jq -r --arg s "-$id" '.[]? | select(.title | startswith("op-gateway-deploy-test-") and endswith($s)) | "\(.id) \(.title)"')
  [ "$swept" = 0 ] && say "  no leftover test items in $vault_c"

  # Groups: delete cascades wirings, attachment, grants and session rows.
  local g
  while IFS= read -r g; do
    [ -n "$g" ] || continue
    docker ps -q --filter "label=nanoclaw-group=$g" | while read -r c; do
      [ -n "$c" ] && docker kill "$c" >/dev/null 2>&1 && say "  killed container of $g"
    done
    if "$NCL" groups delete --id "$g" >/dev/null 2>&1; then
      say "  deleted agent group $g"
    else
      say "  agent group $g already gone (or delete refused)"
    fi
    # Group delete does not reach OneCLI: the agent (identifier = group id) stays.
    local oa
    if [ -x "$ONECLI" ]; then
      while IFS= read -r oa; do
        [ -n "$oa" ] || continue
        if "$ONECLI" agents delete --id "$oa" >/dev/null 2>&1; then
          say "  deleted OneCLI agent for $g"
        else
          say "  could not delete OneCLI agent for $g"
        fi
      done < <("$ONECLI" agents list 2>/dev/null | jq -r --arg g "$g" '.data[]? | select(.identifier == $g) | .id')
    fi
  done < <(jqr '.groups[]? // empty' <"$m")

  # Messaging groups are not cascaded by a group delete.
  local mg
  while IFS= read -r mg; do
    [ -n "$mg" ] || continue
    "$NCL" messaging-groups delete --id "$mg" >/dev/null 2>&1 &&
      say "  deleted messaging group $mg" ||
      say "  messaging group $mg already gone"
  done < <(jqr '.messaging_groups[]? // empty' <"$m")

  # `ncl groups delete` leaves groups/<folder>/ and the session dirs behind.
  local f
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    case "$f" in
      *op-gateway-deploy-test-*)
        # Only claim a removal that happened: `rm -rf` on a missing path succeeds.
        if [ -e "groups/$f" ]; then rm -rf "groups/$f" && say "  removed groups/$f"; fi ;;
      *) say "  refusing to remove unexpected folder: $f" ;;
    esac
  done < <(jqr '.folders[]? // empty' <"$m")
  # An attached group's session directory holds extra/op-gateway, the shim's
  # bind-mount point. Docker creates a mount point as root:root, so the empty
  # directory left behind cannot be removed by the user who ran the test.
  local stuck=()
  while IFS= read -r g; do
    [ -n "$g" ] || continue
    [ -d "data/v2-sessions/$g" ] || continue
    rm -rf "data/v2-sessions/$g" 2>/dev/null
    if [ -d "data/v2-sessions/$g" ]; then
      stuck+=("data/v2-sessions/$g")
    else
      say "  removed data/v2-sessions/$g"
    fi
  done < <(jqr '.groups[]? // empty' <"$m")

  # The instance policy keeps a stanza per attached group until the sweep runs.
  say "  (op-gateway drops the groups from instance $inst_c's policy on its next sweep)"

  if [ "${#stuck[@]}" -gt 0 ]; then
    say ""
    say "Everything else is gone. These session directories need root to remove:"
    printf '  %s\n' "${stuck[@]}"
    say ""
    say "They are empty apart from extra/op-gateway, the shim's bind-mount point,"
    say "which Docker created as root:root. No data of yours is in them. Run:"
    say ""
    say "  sudo rm -rf ${stuck[*]}"
    say ""
    say "The manifest is kept, so this is re-runnable afterwards if you prefer:"
    say "  op-gateway/acceptance/deploy-test.sh --cleanup --run $id"
    return 1
  fi

  rm -rf "${RUNS_DIR:?}/$id"
  say "cleanup done"
}

if [ "$mode" = list ]; then
  [ -d "$RUNS_DIR" ] || { say "no runs recorded"; exit 0; }
  found=0
  for d in "$RUNS_DIR"/*/; do
    [ -f "$d/manifest.json" ] || continue
    found=1
    printf '%s  started %s  vault %s  instance %s  groups %s  items %s\n' \
      "$(basename "$d")" \
      "$(jqr '.started // "?"' <"$d/manifest.json")" \
      "$(jqr '.vault // "?"' <"$d/manifest.json")" \
      "$(jqr '.instance // "?"' <"$d/manifest.json")" \
      "$(jqr '.groups | length' <"$d/manifest.json")" \
      "$(jqr '.items | length' <"$d/manifest.json")"
  done
  [ "$found" = 1 ] || say "no runs recorded"
  exit 0
fi

if [ "$mode" = cleanup ]; then
  if [ -z "$run_id" ]; then
    mapfile -t all < <(ls -1 "$RUNS_DIR" 2>/dev/null)
    [ "${#all[@]}" -gt 0 ] || die "nothing to clean up"
    [ "${#all[@]}" -eq 1 ] ||
      die "more than one run recorded; name one with --run <uuid> (see --list):
$(printf '  %s\n' "${all[@]}")"
    run_id=${all[0]}
  fi
  cleanup_run "$run_id" || exit 1
  exit 0
fi

# ================================================================= the run ===

# --- questions, all of them, now ---------------------------------------------
if [ -z "$vault" ]; then
  [ -t 0 ] || die "--vault is required (the vault this instance's Connect token can read)"
  read -r -p "Vault this instance may read (name or UUID): " vault
  [ -n "$vault" ] || die "no vault given"
fi
if [ -z "$account" ] && [ -t 0 ] && ! "$OP" whoami >/dev/null 2>&1; then
  read -r -p "1Password account for op signin (blank to try without): " account
fi

command -v uuid >/dev/null && RUN=$(uuid) || RUN=$(uuidgen 2>/dev/null | tr 'A-Z' 'a-z')
[ -n "$RUN" ] || die "could not generate a run UUID (install uuid or uuidgen)"
NAME_A=op-gateway-deploy-test-a-$RUN
NAME_B=op-gateway-deploy-test-b-$RUN
NAME_C=op-gateway-deploy-test-c-$RUN
RUN_DIR=$RUNS_DIR/$RUN
mkdir -p "$RUN_DIR" || die "cannot create $RUN_DIR"
jq -n --arg r "$RUN" --arg v "$vault" --arg i "$instance" --arg s "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  '{run:$r, vault:$v, instance:$i, started:$s, groups:[], folders:[], messaging_groups:[], items:[]}' \
  >"$(manifest "$RUN")" || die "cannot write the manifest"

say "op-gateway deployment test"
say "  run        $RUN"
say "  instance   $instance"
say "  vault      $vault"
say "  artifacts  $RUN_DIR"

# On any failure from here on, keep everything and say how to remove it.
# 0 = failed, 1 = passed, 2 = stopped deliberately (--skip-acceptance).
ok=0
created_anything() {
  local m; m=$(manifest "$RUN")
  [ -f "$m" ] || return 1
  [ "$(jq '[.groups, .messaging_groups, .items] | map(length) | add' <"$m" 2>/dev/null)" != 0 ]
}
finish() {
  local rc=$?
  if [ "$ok" = 2 ]; then
    step "Stopped before the acceptance suite, with the groups up"
    say "  run it:     op-gateway/acceptance/run.sh $RUN_DIR/acceptance.env"
    say "  remove it:  op-gateway/acceptance/deploy-test.sh --cleanup --run $RUN"
    exit "$rc"
  fi
  if [ "$ok" = 0 ] && ! created_anything; then
    # Failed before creating anything — there is nothing to investigate.
    rm -rf "${RUNS_DIR:?}/$RUN"
    exit "$rc"
  fi
  if [ "$ok" = 1 ] && [ "$keep" = 0 ]; then
    step "Cleaning up (the run passed)"
    cleanup_run "$RUN" || say "  the run itself passed; only the cleanup above is incomplete"
  elif [ "$ok" = 1 ]; then
    step "Passed; --keep given, so everything is left in place"
    say "  remove it with: op-gateway/acceptance/deploy-test.sh --cleanup --run $RUN"
  else
    step "FAILED — every artifact is left in place for investigation"
    say "  manifest:  $(manifest "$RUN")"
    say "  log:       $RUN_DIR/run.log"
    say "  env:       $RUN_DIR/acceptance.env"
    say "  groups:    $NAME_A (A, attached), $NAME_B (B, attached), $NAME_C (C, unattached)"
    say "  containers: docker ps --filter label=nanoclaw-group=<group-id>"
    say ""
    say "  when you are done:"
    say "    op-gateway/acceptance/deploy-test.sh --cleanup --run $RUN"
  fi
  exit $rc
}
trap finish EXIT

# --- preflight ----------------------------------------------------------------
step "Preflight"
[ -x "$NCL" ] || die "no $NCL — run this from the NanoClaw checkout root"
"$NCL" groups list --json >/dev/null 2>&1 ||
  die "ncl cannot reach the host socket; is the NanoClaw service running?"
say "  ncl reaches the host"

for t in jq docker node; do command -v "$t" >/dev/null || die "$t is not on the PATH"; done

if ! "$OP" whoami >/dev/null 2>&1; then
  if [ -n "$account" ]; then
    eval "$("$OP" signin --account "$account")" || die "op signin failed"
  else
    eval "$("$OP" signin)" || die "op is not signed in and signin failed; run: eval \$(op signin --account <acct>)"
  fi
fi
"$OP" vault get "$vault" --format json >"$RUN_DIR/vault.json" 2>/dev/null ||
  die "op cannot read vault '$vault'"
say "  op signed in, vault readable"

reg=${NANOCLAW_OP_GATEWAY_INSTANCES:-$HOME/.config/nanoclaw/op-gateway-instances.json}
[ -f "$reg" ] || die "no instance registry at $reg; run /add-1password-instance first"
jq -e --arg n "$instance" '.instances[] | select(.name == $n)' >/dev/null <"$reg" ||
  die "instance $instance is not in $reg"
say "  instance $instance is registered"

# `ncl op-gateway grant` refuses a ref whose vault the instance does not serve. What an
# instance serves is what its Connect token can read, which op-gateway reports in its
# status file as UUID and name (the registry's older `vaults` list is the fallback until it
# has). So --vault may be either form, and what run.sh must put in its refs is a form the
# instance lists. Resolve it here rather than let the grant fail four checks into the
# suite with the reason hidden.
vault_id=$(jq -r '.id // empty' <"$RUN_DIR/vault.json")
vault_name=$(jq -r '.name // empty' <"$RUN_DIR/vault.json")
status_dir=$(jq -r --arg n "$instance" '.instances[] | select(.name == $n) | .statusDir // .policyDir' <"$reg")
served() {
  jq -r '.vaults[]? | .id, .name' "$status_dir/status.json" 2>/dev/null
  jq -r --arg n "$instance" '.instances[] | select(.name == $n) | .vaults[]?' <"$reg"
}
VAULT_REF=""
while IFS= read -r v; do
  [ -n "$v" ] || continue
  if [ -n "$vault_id" ] && [ "$v" = "$vault_id" ]; then VAULT_REF=$vault_id; break; fi
  if [ -n "$vault_name" ] && [ "$v" = "$vault_name" ]; then VAULT_REF=$vault_name; break; fi
done < <(served)
if [ -z "$VAULT_REF" ]; then
  die "op-gateway instance $instance does not serve vault '$vault'.
That vault is $vault_name ($vault_id); instance $instance serves:
$(served | sort -u | sed 's/^/  /')
Either pass one of those to --vault, or add this vault to the instance:
  ncl op-gateway add-vault '$vault' --instance $instance"
fi
if [ "$VAULT_REF" = "$vault" ]; then
  say "  instance $instance serves this vault"
else
  say "  instance $instance lists this vault as $VAULT_REF — using that in grant refs"
fi
# Record the resolved form: cleanup deletes items with `op item delete --vault`.
m=$(manifest "$RUN"); jq --arg v "$VAULT_REF" '.vault = $v' <"$m" >"$m.tmp" && mv "$m.tmp" "$m"

[ "$(docker inspect -f '{{.State.Running}}' "op-gateway-$instance" 2>/dev/null)" = true ] ||
  die "container op-gateway-$instance is not running; run op-gateway/scripts/gateway-up.sh $instance"
say "  op-gateway-$instance is running"

op-gateway/scripts/allow-shim-mount.sh --check >/dev/null 2>&1 ||
  die "the shim directory is not under an allowed mount root.
Run op-gateway/scripts/allow-shim-mount.sh — without it the test groups' containers
cannot start, which would look like a gateway fault."
say "  shim mounts are allowlisted"

# --- the three groups ------------------------------------------------------------
step "Creating three agent groups"
make_group() { # <folder> <var>
  local out id
  out=$(ncl_json groups create --folder "$1" --name "$1" 2>&1) ||
    die "ncl groups create failed for $1: $out"
  id=$(printf '%s' "$out" | jqr '.data.id // .data.group.id // empty')
  [ -n "$id" ] || die "could not read the new group id for $1 from: $out"
  printf -v "$2" '%s' "$id"
  record groups "$id"; record folders "$1"
  say "  $1 -> $id"
}
make_group "$NAME_A" GROUP_A
make_group "$NAME_B" GROUP_B
make_group "$NAME_C" GROUP_C

step "Wiring each to its own cli chat"
make_wiring() { # <platform-id> <agent-group-id>
  local out mg
  out=$(ncl_json messaging-groups create --channel-type cli --platform-id "$1" --name "$1" --is-group true 2>&1) ||
    die "ncl messaging-groups create failed for $1: $out"
  mg=$(printf '%s' "$out" | jqr '.data.id // .data.messaging_group.id // empty')
  [ -n "$mg" ] || die "could not read the new messaging-group id from: $out"
  record messaging_groups "$mg"
  out=$(ncl_json wirings create --messaging-group-id "$mg" --agent-group-id "$2" 2>&1) ||
    die "ncl wirings create failed for $1: $out"
  say "  cli/$1 -> $2"
}
make_wiring "$NAME_A" "$GROUP_A"
make_wiring "$NAME_B" "$GROUP_B"
make_wiring "$NAME_C" "$GROUP_C"

# --- start a container for each -------------------------------------------------------
# This comes BEFORE the attach, and the order is load-bearing. `ncl op-gateway
# attach` resolves the group to a OneCLI agent whose identifier is the agent
# group id, and that agent is created by ensureAgentReady() — reached only from
# the gateway session lease that container-runner takes when a container
# spawns. A group that has never run a container has no agent, and the attach
# fails with "OneCLI agent <id> not found".
#
# A session, and so a container, exists only once a message has been routed to
# the group. The cli channel's socket takes a `to` address, which is how an
# operator transport injects one; each admin connection is one-shot and does not
# disturb a chat client.
step "Starting a container for each group (this is what creates its OneCLI agent)"
wake() { # <platform-id>
  node -e '
    const net = require("net");
    const s = net.connect(process.argv[1]);
    s.on("connect", () => {
      s.write(JSON.stringify({
        text: "Reply with READY and nothing else.",
        to: { channelType: "cli", platformId: process.argv[2], threadId: null },
      }) + "\n");
      setTimeout(() => { s.end(); process.exit(0); }, 1500);
    });
    s.on("error", (e) => { console.error(String(e.message)); process.exit(1); });
  ' "data/cli.sock" "$1" || die "could not inject a message for $1 over data/cli.sock"
}
wake "$NAME_A"; wake "$NAME_B"; wake "$NAME_C"

agent_container() {
  docker ps -q --filter "label=nanoclaw-group=$1" --filter label=nanoclaw-role=agent | head -1
}
# wait_container <group> <not-this-id> <seconds>: a running container for the
# group whose id is not <not-this-id>. Pass "" to accept any.
wait_container() {
  local deadline=$(( $(date +%s) + $3 )) c
  while :; do
    c=$(agent_container "$1")
    if [ -n "$c" ] && [ "$c" != "$2" ]; then printf '%s' "$c"; return 0; fi
    [ "$(date +%s)" -lt "$deadline" ] || return 1
    sleep 5
  done
}

step "Waiting for the three containers (up to 180 s)"
CA=$(wait_container "$GROUP_A" "" 180) || die "group A's container did not start.
Check logs/nanoclaw.error.log — a mount the allowlist rejects shows up there."
CB=$(wait_container "$GROUP_B" "" 180) || die "group B's container did not start"
CC=$(wait_container "$GROUP_C" "" 180) || die "group C's container did not start"
say "  A=$CA B=$CB C=$CC"

# --- attach A and B (not C) --------------------------------------------------------
step "Attaching A and B to instance $instance (C stays unattached)"
for pair in "A:$GROUP_A" "B:$GROUP_B"; do
  out=$("$NCL" op-gateway attach --group "${pair#*:}" --instance "$instance" 2>&1) ||
    die "ncl op-gateway attach failed for ${pair%%:*}: $out"
  say "  ${pair%%:*} attached"
done

# --- restart A and B so the shim mount reaches a live container ------------------------
# attach adds the shim mount to the group's container config; a container that
# is already running does not have it. --message is what makes restart respawn
# instead of waiting for the next user message.
step "Restarting A and B so the shim mount lands"
for pair in "A:$GROUP_A:$CA:$NAME_A" "B:$GROUP_B:$CB:$NAME_B"; do
  name=${pair%%:*}; rest=${pair#*:}; gid=${rest%%:*}; rest=${rest#*:}
  oldc=${rest%%:*}; plat=${rest#*:}
  if [ -n "$(agent_container "$gid")" ]; then
    out=$("$NCL" groups restart --id "$gid" --message "Reply with READY and nothing else." 2>&1) ||
      die "ncl groups restart failed for $name: $out"
  else
    # restart only targets a session that still has a running container; if this
    # one idled out between the wake and here, a fresh message brings it back
    # and it picks up the mount just the same.
    say "  $name had already exited; waking it instead of restarting"
    wake "$plat"
    oldc=""
  fi
  newc=$(wait_container "$gid" "$oldc" 180) ||
    die "$name did not come back after the restart (was ${oldc:-none}).
See logs/nanoclaw.error.log; a mount the allowlist rejects stops the respawn here."
  case $name in A) CA=$newc ;; B) CB=$newc ;; esac
  say "  $name respawned as $newc"
done

SHIM=/workspace/extra/op-gateway/op
docker exec "$CA" test -x "$SHIM" || die "group A has no shim at $SHIM after the attach and restart"
docker exec "$CB" test -x "$SHIM" || die "group B has no shim at $SHIM after the attach and restart"
docker exec "$CC" test -e /workspace/extra/op-gateway &&
  die "group C has a shim but must not: it was never attached"
say "  A and B carry the shim; C does not"

# --- hand over to the acceptance suite ---------------------------------------------
cat >"$RUN_DIR/acceptance.env" <<ENV
# Written by deploy-test.sh for run $RUN. Sourced by run.sh.
GROUP_A=$GROUP_A
GROUP_B=$GROUP_B
GROUP_C=$GROUP_C
VAULT=$VAULT_REF
INSTANCE=$instance
ITEM_PREFIX=op-gateway-deploy-test
ITEM_SUFFIX=$RUN
OUT=$RUN_DIR/run.log
ENV

if [ "$skip_acceptance" = 1 ]; then
  step "--skip-acceptance: stopping with the groups up"
  ok=2
  exit 0
fi

step "Running the acceptance suite (about five minutes)"
say "  items will be named op-gateway-deploy-test-<slot>-$RUN"
# stdin from /dev/null so the one manual check prints MANUAL instead of waiting.
if op-gateway/acceptance/run.sh "$RUN_DIR/acceptance.env" </dev/null; then
  ok=1
  step "PASS — every check in the acceptance suite passed"
else
  ok=0
  step "FAIL — see $RUN_DIR/run.log"
  exit 1
fi
