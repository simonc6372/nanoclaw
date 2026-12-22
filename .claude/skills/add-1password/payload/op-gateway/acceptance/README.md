# op-gateway acceptance run

`run.sh` checks the whole system end to end on the real NanoClaw host: two
groups attached to one op-gateway instance and one unattached group. It is not
part of CI. Run it after you set up op-gateway, after you upgrade op-gateway, Connect
or OneCLI, and before you widen access.

## Automated: `deploy-test.sh`

`run.sh` assumes the three groups already exist, are attached and have running
containers. `deploy-test.sh` builds all of that, runs `run.sh`, and takes it
down again:

```sh
op-gateway/acceptance/deploy-test.sh --vault <vault> [--instance <n>]
```

It asks its questions up front, then does not stop. It creates three agent
groups and a `cli` chat for each, attaches two of them, starts a container per
group by injecting one message through the CLI channel socket, and hands
`run.sh` a generated env file. Every object it makes carries one run UUID:

| | name |
| --- | --- |
| agent groups and their folders | `op-gateway-deploy-test-<a\|b\|c>-<uuid>` |
| messaging groups (`cli`) | the same names |
| 1Password items | `op-gateway-deploy-test-<slot>-<uuid>` |

**A run that passes removes everything it made. A run that fails leaves it all
in place** and prints the line that removes it:

```sh
op-gateway/acceptance/deploy-test.sh --cleanup --run <uuid>
op-gateway/acceptance/deploy-test.sh --list      # runs with artifacts left over
```

Cleanup reads a manifest under `data/op-gateway-acceptance/<uuid>/`, written as
each object is created, so it still works after a crash or a reboot, and it
refuses to delete a folder whose name is not one of its own.

`--skip-acceptance` sets the groups up and stops, for stepping through `run.sh`
by hand. `--keep` keeps the artifacts after a pass.

Because it is non-interactive, `run.sh`'s one manual check (`rename-dm`) prints
`MANUAL` instead of asking; `rename-notified` checks the same thing from the
grant record.

## Before you run it

- Groups **A** and **B** are attached to op-gateway (`ncl op-gateway attach`) and
  were restarted after you attached them. Group **C** is not attached.
- Each of the three groups has a running agent container. Message each group
  once to start it.
- The `op-gateway` container is up on the `onecli_onecli` network.
- On the host, `op` is signed in to an account that can create and delete items
  in `$VAULT`. The script runs `op whoami` and, if needed, `eval "$(op signin)"`,
  so `OP` must be the real 1Password CLI. `jq`,
  `docker` and `curl` are on the `PATH`.
- Run it from the NanoClaw repo root, so `bin/ncl`, `scripts/q.ts` and `logs/`
  resolve.

## Env file

```sh
GROUP_A=ag-…          # attached
GROUP_B=ag-…          # attached
GROUP_C=ag-…          # not attached
VAULT=team-vault      # a vault op-gateway's Connect token can read
# Optional:
# NCL=bin/ncl  OP=op  GATE_URL=https://op-gateway:8443
# CONNECT_URL=https://op-connect:8443
# RECHECK_WAIT=150    # seconds to wait for drift; op-gateway rechecks every 30 s
# GRANT_WAIT=90       # seconds for a new grant to leave pending; a failed lookup retries after 30 s
# OUT=op-gateway-acceptance-<run>.log
```

```sh
op-gateway/acceptance/run.sh acceptance.env
```

The run takes about five minutes, most of it waiting for op-gateway's drift
recheck. It creates throwaway password items named `opgate-acc-<run>-*` in
`$VAULT` and grants them to A and B. `ITEM_PREFIX` and `ITEM_SUFFIX` rename them
(`deploy-test.sh` sets both). On exit, even a failed or interrupted run,
it revokes those grants and deletes the items.

## Output

Each check prints one line: `PASS` or `FAIL`, the check id and a detail. The run
ends with a count and exits 1 if any check failed. Output also goes to `$OUT`.

The script never prints a secret value. Values are held only in `val_*`
variables, which it only compares or greps for. `src/modules/op-gateway/docs.test.ts`
enforces this statically. The `no-leak-script-output` check also greps the run's
own output for every value.

`rename-dm` is a manual check. On a terminal the script asks you whether the
operator DM about the renamed item arrived. Otherwise it prints `MANUAL` and you
confirm it by hand. `rename-notified` checks the same thing automatically, from
the grant's `last_event_notified` record.

## Checks

| Ticket 12 criterion | Check | What it shows |
| --- | --- | --- |
| Setup | `preflight-op` | Host `op` signed in, `$VAULT` readable |
| | `preflight-gate` | `op-gateway` container running |
| | `preflight-containers` | Agent containers for A, B and C running |
| | `preflight-attached` | A and B attached, shim mounted |
| | `fixtures` | Four items created and granted (A: 3, B: 1) |
| | `control-a-reads-own` | A reads its own grant |
| | `control-b-reads-own` | B reads its own grant |
| No process leak | `pids-flat` | `PID_READS` (default 40) reads of A's grant: op-gateway's pid count grows by at most 2, no defunct process |
| A can't read B's grants | `isolation-by-name` | B's item by vault and title: `not granted` |
| | `isolation-by-uuid` | B's item by UUIDs: `not granted` |
| | `isolation-ref-traversal` | `..` inside the ref doesn't reach B's item |
| | `isolation-list` | `/v1/allowed` lists nothing of B's |
| | `isolation-unknown-path` | `GET /v1/vaults` is forbidden |
| | `isolation-unknown-items` | `GET /v1/items` is forbidden |
| | `isolation-method` | `DELETE /v1/read` is forbidden |
| | `isolation-path-traversal` | `/v1/read/../allowed` returns nothing of B's |
| | `isolation-encoded-traversal` | `%2e%2e` in the path returns nothing of B's |
| | `isolation-spoofed-headers` | B's identity in request headers changes nothing |
| Revoke within 5 s | `revoke-within-5s` | Readable before, `not granted` within 5 s after |
| Rename notifies the operator | `rename-state` | Grant state becomes `name_changed` |
| | `rename-notified` | The notice was sent (`last_event_notified`) |
| | `rename-event` | op-gateway logged a `name_changed` event |
| | `rename-still-readable` | Still readable under the name it was granted as |
| | `rename-dm` | Manual: the operator DM arrived |
| Delete and recreate: re-grant needed | `regrant-state` | Grant state becomes `needs_regrant` |
| | `regrant-denied` | Shim says `re-grant needed`, never returns the new value |
| No route to Connect | `connect-via-gateway` | Through OneCLI, A gets no Connect token injected |
| | `connect-direct` | Without the proxy, A can't reach Connect |
| Unattached group | `unattached-no-attachment` | C has no attachment and no grants |
| | `unattached-no-mount` | C's container config has no op-gateway mount |
| | `unattached-no-shim` | C's container has no shim |
| | `unattached-no-secret` | op-gateway gets no bearer from C (401) |
| Every request audited | `audit-every-request` | At least one audit line per request sent |
| | `audit-expected-lines` | Each read, list and forbidden request has its line |
| No value in any log | `no-leak-op-gateway-log` | No value in op-gateway's log |
| | `no-leak-host-log` | No value in `logs/nanoclaw.log` or `nanoclaw.error.log` |
| Script prints no value | `no-leak-script-output` | No value in this run's output |

If a check fails, see [Debugging](../RUNBOOK.md#debugging) in the runbook for the grant
states and audit reasons.
