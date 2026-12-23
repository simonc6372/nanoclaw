# op-gateway: per-group 1Password item grants

Per-secret 1Password reads for NanoClaw agent groups, over 1Password Connect.
Installed by `/add-1password`; more instances by `/add-1password-instance`.
Setup, operations, teardown and debugging: [RUNBOOK.md](RUNBOOK.md). The block
`attach` adds to a group's instructions: [agent-instructions.md](agent-instructions.md).

```
agent `op read` shim ─curl─▶ OneCLI gateway ─(injects group bearer)─▶ op-gateway-<n>
op-gateway-<n> ─real `op read`─▶ OneCLI gateway ─(injects token <n>)─▶ op-connect ─▶ vaults
```

- A group authenticates only by its bearer, which OneCLI injects. op-gateway keeps
  just its SHA-256 and compares in constant time. Identity headers are ignored.
- A grant pins a vault UUID and an item UUID, and optionally one field: a field grant
  allows only that field, an item grant allows every field. A reference
  must first name a grant, by UUID or by the names in the grant's own `ref`; only
  then is a name reference resolved with `op item get` and its UUIDs compared. So
  1Password is never consulted for items the caller was not granted.
  A grant by name (empty UUIDs in the policy) is resolved by op-gateway itself with
  `op item get` and pinned in memory only; until then it is pending and matches
  nothing. An unknown name is `not_found`, duplicate titles are `ambiguous`; neither
  is ever readable. A transient `op` failure is retried (`OP_GATEWAY_RETRY_INTERVAL`, 30s).
  Ungranted, nonexistent and malformed references all get `403 not granted: <ref>`.
- Reads always go by the pinned UUIDs. Every `OP_GATEWAY_RECHECK_INTERVAL` (30s) op-gateway
  checks each pinned item. A renamed item stays readable under the names it was
  granted as and is reported `name_changed` with its new names. An item that is gone
  (deleted, or replaced by a new item of the same name, which has a new UUID) is
  `needs_regrant` and reads get `403 re-grant needed: <ref>`; the grant is never moved
  to the new item. Each change is audited once as a `result: event` line.
- Each group is limited to `OP_GATEWAY_RATE_LIMIT` (60) authenticated requests a minute;
  over that it gets `429` with `Retry-After`. Request headers must arrive within
  `OP_GATEWAY_READ_TIMEOUT` (5s). Request bodies, `Transfer-Encoding` and `Upgrade` are
  refused with 403. op-gateway is not a proxy, so it forwards no headers.
- No cache: every allowed read runs `op read` with a timeout (`OP_GATEWAY_OP_TIMEOUT`).
- One JSON audit line per request on stdout: `time, group, ref, item_uuid, request, result, reason` (`request` only for a forbidden path or method).
  Never the value.
- op-gateway holds no Connect token (`OP_CONNECT_TOKEN=gateway-managed`).

## Endpoints

| | |
|---|---|
| `GET /v1/read?ref=op://…` | value as the body (200), 403, 401 if unauthenticated, 429 if rate limited, 502 if `op` fails |
| `GET /v1/allowed` | the caller's grants as JSON |
| `GET /healthz` | `ok`, no auth |

Anything else, including non-GET, is 403.

## Files

The policy file is written only by NanoClaw, and the status file only by op-gateway.
Formats are defined by `testdata/fixtures/policy.json` and
`testdata/fixtures/status.json`, which both sides' tests use.

op-gateway polls the policy file (`OP_GATEWAY_POLL_INTERVAL`, 1s) and applies a change
without a signal, so a grant or revoke takes effect within a few seconds. op-gateway
refuses to start on a policy it cannot parse, or on a policy file or directory that
is group- or world-writable; a missing file starts with nothing granted. A bad
policy after a good one keeps the last good policy. Either way the status file reports `load.ok: false`
and the error. The status file reports each grant's `state` (`pending`, `active`,
`name_changed`, `needs_regrant`, `not_found`, `ambiguous`) and, once resolved, its
UUIDs and current names. A grant in the policy may carry the `vault_name` and
`item_title` it was granted as; op-gateway compares them to the item's current names.

## Instances

One **op-connect** server (`api` and `sync`) serves the whole install, for one 1Password
account and the vaults that account's Connect server was granted. Reading through it are
one or more **op-gateway instances**, each named by a short number or name `<n>`
(1, 2, `finance`, …). An agent group attaches to exactly one instance.

| Thing | Name |
|---|---|
| Connect containers (one set) | `op-connect-api`, `op-connect-sync`, host `op-connect:8443` |
| Connect settings | `data/op-connect/connect.env` (account + item URI; references, no secret) |
| op-gateway container | `op-gateway-<n>`, host `op-gateway-<n>:8443` |
| OneCLI agent | `op-gateway-<n>` |
| OneCLI Connect-token secret | `op-connect-token-<n>` (host pattern `op-connect`), attached to that agent only |
| Instance files | `data/op-gateway-<n>/` (`instance.env`, `proxy.env` mode 600, `policy/`, `state/`, `onecli-ca.pem`) |
| Agent shim | `mounts/op-gateway-<n>/op` (agents see it at `/workspace/extra/op-gateway/op`) |
| Registry entry | `name: "<n>"` in `~/.config/nanoclaw/op-gateway-instances.json` |

**What separates two instances is their Connect token.** Each instance's token is minted
read-only for that instance's vaults alone, is stored as its own OneCLI secret, and is
attached to that instance's OneCLI agent only — so even though both instances call the
same `op-connect`, one cannot read the other's vaults. Which group may read which item
within an instance is the softer layer on top, enforced by op-gateway from its policy
file (`ncl op-gateway grant`). Use separate instances for sets of vaults that must not share
a credential, and one instance with several groups where per-item grants are enough.

Vaults are reachable only if the account's Connect server was granted them, so adding a
vault to any instance can mean granting it to that server first
(`op connect vault grant`) and re-minting the instance's token. `ncl op-gateway add-vault`
and `remove-vault` do all of it (see "Changing an instance's vaults").

## Running

Prerequisites: OneCLI running on the same Docker host (network `onecli_onecli`), the
1Password CLI `op` on the host, and a 1Password item holding the Connect server's
credentials and TLS key and certificate (see the skill's prerequisites). op-gateway runs
as uid 999 (`opuser`), so `data/op-gateway-<n>/state` must be writable by that uid. It
writes `status.json` as mode 0644 so the NanoClaw host can read it.

Once per install:

```
op-gateway/scripts/connect-bootstrap.sh --account <acct>.1password.com --item op://<vault>/<item>
op-gateway/scripts/connect-up.sh                 # op-connect api + sync; credentials read with `op read`
```

Then once per instance:

```
op-gateway/scripts/new-instance.sh <n> --vaults <v1>,<v2>      # dirs, shim, registry, TLS-skip entry
(cd ~/.onecli && docker compose up -d <gateway service>)        # if the TLS-skip list changed
op-gateway/scripts/connect-token.sh <n> --server <name>        # OneCLI agent, read-only token, proxy.env
op-gateway/scripts/gateway-up.sh <n>                           # op-gateway-<n>
```

`connect-bootstrap.sh` and `new-instance.sh` write `~/.onecli/docker-compose.override.yml` with
`GATEWAY_SKIP_VERIFY_HOSTS` set to the base file's list plus `op-connect` and every
`op-gateway-<n>` (the override keeps what earlier runs added). Compose loads the override
on its own only when no `-f` is given (`cd ~/.onecli && docker compose …`, as in
`docs/onecli-upgrades.md`). `/add-onecli` setup, which `/update-nanoclaw` re-runs, passes
`-f`, so it names the override explicitly when one exists. OneCLI's own installer
(`onecli.sh/install`) is not checked here. After a reinstall, check
`GATEWAY_SKIP_VERIFY_HOSTS` still lists those hosts, then recreate the gateway as the
script prints.

## Wiring a group with `ncl op-gateway`

NanoClaw reads its op-gateway instances from `~/.config/nanoclaw/op-gateway-instances.json`:

```json
{ "instances": [ { "name": "1", "hostname": "op-gateway-1",
    "policyDir": "/abs/path/data/op-gateway-1/policy", "statusDir": "/abs/path/data/op-gateway-1/state",
    "shimDir": "/abs/path/mounts/op-gateway-1" } ] }
```

`statusDir` defaults to `policyDir`. The registry does not list vaults: an instance serves
the vaults its Connect token can read, which op-gateway reports in its status file, and a
grant naming any other vault is refused. (An older registry may still carry a `vaults` list;
it is used only until op-gateway has reported.) See "Changing an instance's vaults" below.

```
ncl op-gateway attach --group <id> --instance <n>   # bearer in OneCLI, shim mount, policy
ncl op-gateway grant op://<vault>/<item>[/<field>] --group <id> # by UUID or name; waits up to 5s
ncl op-gateway list --group <id>                      # grants, state, UUIDs, instance
ncl op-gateway list --all                             # operator only: every group's live grants and attachments
ncl op-gateway list --vault <uuid|name>               # operator only: who can read from that vault
ncl op-gateway list --item <uuid|name|op://ref>       # operator only: who can read that item (or field)
ncl op-gateway revoke <grant id | ref> --group <id>
ncl op-gateway detach --group <id>                    # also removes all its grants
ncl op-gateway rotate-bearer --group <id>             # new bearer; old one dead at once, no restart
ncl op-gateway record-token --instance <n> [--expires <date>] # Connect token expiry (default 90 days)
ncl op-gateway remove-instance --instance <n>        # unregister; refused while groups are attached
ncl op-gateway vaults [--instance <n>]                # operator only: the vaults an instance serves
ncl op-gateway add-vault <vault> --instance <n> [--server <connect server>]   # operator only
ncl op-gateway remove-vault <vault> --instance <n>    # operator only
```

`grant` returns the state op-gateway reported, or `pending` if it has not answered
within `OP_GATEWAY_STATUS_WAIT_MS` (5000); `list` picks up the answer later. A grant
by name that becomes active is pinned to its UUIDs in the policy. Agents can request
`grant`, `revoke`, `attach` and `detach` for their own group; each waits for operator
approval. `op://<vault>/<item>/<field>` (or `.../<section>/<field>`) grants one field;
a field and an item grant on the same item can coexist. Restart the group after `attach`
so its container gets the shim.

Every 10 s the op-gateway sweep reads each instance's status file and tells the operator once when a
granted item is renamed, needs a re-grant, or the policy fails to load (`list`
shows `renamed_to` for a renamed grant). Revoke and grant again to fix either drift
state.

`ncl groups delete` on an attached group drops its grants and attachment with the group
(the tables cascade) and records its bearer secret for cleanup. Within about 10 s the sweep
removes it from the policy (op-gateway rejects the bearer at its next reload, within a
second) and deletes its OneCLI secret; if either step fails, the operator gets one notice
and the sweep keeps retrying. A OneCLI failure in `detach` or `rotate-bearer` comes back
as a warning naming the leftover secret id. If the policy cannot be rewritten, `detach`
still removes the OneCLI secret and warn that op-gateway may accept the bearer
until the policy is fixed; `rotate-bearer` instead fails and keeps the old bearer.
A bare `--expires` date is midnight in the install timezone.

Run `record-token` each time an instance's Connect token is issued or replaced. The
sweep sends the operator one reminder from 10 days before it expires (or once it
has expired); recording again re-arms it.

`op-gateway/scripts/connect-token.sh <n>` mints the Connect token and stores it in OneCLI; the table below is what it does, for wiring by hand.

### Changing an instance's vaults

An instance serves exactly the vaults its Connect token can read, and a token's vaults are
fixed when it is minted. op-gateway asks Connect (`GET /v1/vaults`) every `OP_GATEWAY_VAULT_INTERVAL`
(10 s) and writes the result to `status.json` (`vaults`: id and name, sorted by id; the key is
absent until a listing has succeeded). `grant` checks against that report, so there is no
second list to keep in step with the token. `ncl op-gateway vaults` shows it.

`add-vault` and `remove-vault` change the set by running `scripts/set-vaults.sh`, which:

1. resolves the vault in the account (an unknown vault stops here);
2. for `add`, lets the Connect server read the vault (`op connect vault grant`; a refusal for
   a vault it already has is ignored, and the mint says if the server really cannot see it);
   for `remove`, refuses while any group holds a grant on the vault or if it is the only vault;
3. mints a new token for the new list (`connect-token.sh --vaults … --revoke-old`), stores it as
   the OneCLI secret `op-connect-token-<n>`, attaches it, and drops the old secret;
4. deletes the instance's earlier Connect tokens in 1Password, so a vault removed from the
   list is really out of reach and not merely unused. Only names it mints count
   (`op-gateway-<n>-YYYYMMDD`, optionally `-N`), so changing `main` leaves `main-2`'s alone;
5. records the new list (by UUID) and the server's name in `instance.env`, which is what a later
   plain rotation of the token mints from.

No restart: OneCLI injects the new token on the next request. `ncl` waits (up to
`OP_GATEWAY_VAULT_WAIT_MS`, 30 s) for the gateway to report the new list.

The exception is a gateway that runs as a OneCLI agent with a name other than
`op-gateway-<n>` (installs from before that name), or that was never started. The swap then
creates or uses `op-gateway-<n>` and writes a new `proxy.env`, which a running gateway only
reads when it is created. The script prints a NOTICE naming the agent the gateway still
uses, exits 75, and `ncl` returns `restart_needed: true` without waiting. Until
`op-gateway/scripts/gateway-up.sh <n>` recreates the gateway, an added vault is not served and
a removed one is still readable. Afterwards delete the old agent, any `op-connect` secret
attached to it alone, and the Connect token it used: the script does not touch those.

Minting needs a signed-in `op`, and a session belongs to the shell that created it, so the
NanoClaw host service cannot do it. Run from the host, `add-vault` and `remove-vault` stop
before changing anything (exit 78) and print the exact command to run from your own shell:

```
eval $(op signin --account <account>)
op-gateway/scripts/set-vaults.sh <n> add|remove <vault> [--server <connect server>]
```

The server name is needed the first time; it is remembered in `instance.env`. Both commands
are operator-only: an agent cannot run them at any `cli_scope`.

## Wiring a group by hand

op-gateway needs two kinds of OneCLI secret. They are easy to mix up:

| Secret | Value | Host pattern | Attach to |
|---|---|---|---|
| group bearer, one per group | random hex from `openssl rand -hex 32` | `op-gateway-<n>` | the group's agent |
| Connect token, one per instance | a 1Password Connect access token (`eyJ…`) | `op-connect` | the `op-gateway-<n>` agent |

Both use header `Authorization` and format `Bearer {value}`. op-gateway never
calls itself, so a bearer attached to the `op-gateway-<n>` agent does nothing.

1. Make a bearer and add its SHA-256 and a grant to `policy.json`.
2. Store the bearer as a OneCLI generic secret (row 1 above) and attach it to the group's agent.
3. Mount `shim/op` into the group as `op`. `op read [-n] op://vault/item/field` then works.
4. Issue a Connect token with read access to this instance's vaults only (1Password.com →
   Developer → Connect servers → your server → New Token, or
   `op connect token create op-gateway-<n> --server <server> --vault <vault>,r`). Store it
   as row 2 above, naming the secret for the instance, and attach it to the
   `op-gateway-<n>` agent alone — that attachment is what keeps one instance's vaults
   out of another's reach.

If granted reads return `502 op read failed`, check step 4 first.

## Tests

`go test ./...` builds the binary and runs it against `testdata/fakeop/op` on PATH,
a temp policy directory, and a fake gateway that injects the bearer for the shim.
