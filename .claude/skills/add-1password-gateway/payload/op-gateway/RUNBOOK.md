# 1Password gateway operator runbook

How to stand up an op-gateway instance, wire groups to it, keep it running, and take it
down. [README.md](README.md) is the reference for behaviour, endpoints and file
formats; this file is the procedure. The two-group acceptance run is
[acceptance/README.md](acceptance/README.md).

## Rules for every step

- **Never print, log, paste or commit** a Connect token, a group bearer, op-gateway's
  OneCLI agent token, or the proxy URL in `.env` (it contains that token). Write
  secrets with `umask 077` straight into a file, refer to the file by path, and
  `shred -u` it once it is loaded.
- Never run a command whose unfiltered output holds credentials: `onecli agents
  list`, `docker inspect`, `docker compose config`. Filter to the fields you need.
- **Host `op` sessions.** A session doesn't carry over between shell calls, and
  neither do shell variables. Every call that runs `op` starts with
  `export OP_ACCOUNT=<account>; op signin && …` and chains the rest of that step's
  `op` commands in the same call. If it fails, first assume the sign-in approval is
  still pending: change nothing, and re-run the same call once the operator has
  approved it.
- **Check before you create.** Before re-running any step that creates something
  (a token, a secret, an agent, a container), list what already exists and reuse it.
- Ask before restarting or reconfiguring the OneCLI gateway, NanoClaw, or a Docker
  network.
- If a step fails, stop and report the error with secrets redacted. Never widen
  access to work around a failure.

## 1. Setup

`/add-1password-gateway` (the Connect server and the first instance) and
`/add-1password-gateway-instance` (each later instance) run these steps. One op-connect
server serves the install; each instance reads through it with its own token.
`<dir>` below is `data/op-gateway-<n>`.

### 1.1 Prerequisites in 1Password (once per install)

Before anything runs, create the Connect server and one item holding its credentials, in
a vault your own `op` account can read and that the Connect server itself does **not**
serve:

1. In 1Password.com → Developer → Connect servers, create a Connect server and grant it
   every vault any instance will serve. Download its `1password-credentials.json`.
   (CLI: `op connect server create <name> --vaults <v1>,<v2>`.)
2. Nothing else by hand. 1Password saves the credentials file on an item of its own
   (category **Document**, named like `<server> Credentials File`), and
   `connect-bootstrap.sh` reads it from there and generates the TLS pair itself.
3. Give the setup that item's URI at the item level: `op://<vault>/<item name or id>` —
   quoted, since the name contains spaces.

   `connect-bootstrap.sh` resolves it to UUIDs and records them in `connect.env`; later
   reads address the item by UUID, so a rename or a space in the name cannot break them.
   A Document holds the credentials file as its content (`op document get`) while other
   categories hold it as an attachment (`op read op://…/<file>`) — both are handled.

   A Document item does carry the TLS pair as custom fields alongside its attachment, so
   one item normally serves both. `--tls-item op://<vault>/<other item>` puts the pair on
   an item of its own if you prefer that.

Adding a vault later means granting it to this server (`op connect vault grant --server
<server> --vault <vault>`) and re-minting the token of each instance that should read it.

### 1.1a When `op` has to be signed in

`op` is needed at three moments, and a session belongs to one shell only
(`OP_SESSION_<account>`, about 30 minutes idle), so **run these from your own signed-in
shell** — not from an agent, which does not inherit it:

| Moment | Script | How often |
|---|---|---|
| Bootstrap: validate the item, store the TLS pair | `connect-bootstrap.sh` | once |
| Start op-connect — it reads the item at **every** start | `connect-up.sh` | every restart |
| Mint or rotate an instance's Connect token | `connect-token.sh` | per instance, each 90-day rotation |

```
eval $(op signin --account <acct>.1password.com)
```

A host with the 1Password desktop app approves each `op` call transparently and shows
none of this; a headless host has nothing to approve, so every one of those scripts stops
with "op is not signed in" and the command to fix it rather than failing obscurely.

### 1.2 Start op-connect (once per install)

```
eval $(op signin --account <acct>.1password.com)                   # the one session this run needs
op-gateway/scripts/connect-bootstrap.sh --account <acct>.1password.com --item op://<vault>/<item>
(cd ~/.onecli && docker compose up -d <gateway service>)           # with the operator's OK; the script prints it
op-gateway/scripts/connect-up.sh
docker run --rm --network onecli_onecli docker.io/curlimages/curl:8.24.0@sha256:7e4453d5b75226300a567e6b7b865d8c0da503d1550bbf5cd57849d69c8d9d4c -sk https://op-connect:8443/heartbeat   # prints .
```

`connect-bootstrap.sh` does every install-time `op` interaction in one run: it demands a
session, checks the item is readable and carries `1password-credentials.json`, ensures the
`op-connect` TLS pair is in the item (generating it when absent, expired or `--rotate`,
written with `op item edit` field assignments, which change only the two fields they name
and leave the attachment alone, then read back and compared), then records the account and
item URI in `data/op-connect/connect.env` (references only, no secret) and adds
`op-connect` to the gateway's `GATEWAY_SKIP_VERIFY_HOSTS`. `connect-up.sh` reads the
credentials and the TLS pair from the item with `op read` into the compose environment,
never to disk, and starts `op-connect-api` and `op-connect-sync`.

The pair is passed to `op item edit` as a command argument, so it is briefly visible in
this host's process table. That is deliberate: the pair is generated on this host seconds
earlier, is only ever presented by this install's internal `op-connect` listener, and
`--rotate` replaces it at any time. No other secret is ever passed this way.

### 1.3 Add an instance

```
op-gateway/scripts/new-instance.sh <n> --vaults <v1>,<v2>          # each vault by name and UUID
(cd ~/.onecli && docker compose up -d <gateway service>)           # with the operator's OK, if the skip list changed
op-gateway/scripts/connect-token.sh <n> --server <connect server name>   # also records the expiry with ncl
op-gateway/scripts/gateway-up.sh <n>
```

Checks: `docker logs op-gateway-<n> 2>&1 | tail -5` shows it listening, and
`jq .load data/op-gateway-<n>/state/status.json` shows `"ok": true`. `new-instance.sh`
leaves an empty policy behind, so `ok: false` here always means something is wrong —
op-gateway does start with no policy file at all, granting nothing, but reports the
missing file as a load error.

What the scripts do, so you can do it by hand or repair it:

- `new-instance.sh` makes `<dir>/{policy,state}` (policy dir not group- or world-writable;
  `state` owned by uid 999, which may need `sudo chown 999 <dir>/state`), copies the
  OneCLI gateway CA (public) to `<dir>/onecli-ca.pem` mode 644 (an unreadable CA shows up
  later as `x509: unknown authority`), installs the shim to `mounts/op-gateway-<n>/op` with
  its default URL set to `https://op-gateway-<n>:8443`, writes `<dir>/instance.env`, adds the
  instance to `~/.config/nanoclaw/op-gateway-instances.json`, writes an empty
  `<dir>/policy/policy.json` (NanoClaw replaces it on the first attach) and adds
  `op-gateway-<n>` to the gateway's `GATEWAY_SKIP_VERIFY_HOSTS`. The shim dir is mounted into attached groups
  read-only, so it must be under a root in `~/.config/nanoclaw/mount-allowlist.json`
  (otherwise the host log shows `Additional mount REJECTED`). The policy and state dirs
  must **not** be under a mount root.
- `connect-token.sh` creates the OneCLI agent `op-gateway-<n>` (the instance reaches
  op-connect as its own agent, so its token is injected only for it), writes the agent's
  proxy URL to `<dir>/proxy.env` mode 600, mints a read-only Connect token (90 days) for
  **this instance's vaults only** and stores it as the OneCLI secret `op-connect-token-<n>`
  (host pattern `op-connect`), attached to that agent alone. That attachment is the
  boundary between instances: check `onecli agents grants list --id <agent id>` lists
  exactly this instance's token, and that no group's agent holds any `op-connect` secret.
- `vaults` in the registry must match the instance's token vaults, each listed by UUID and
  by name (grants by name need the name).

### 1.4 Upgrading an install made before the op-gateway rename

An install that ran the earlier `op-gate` layout keeps serving reads: the registry supplies
each instance's hostname and directories, so its container may stay named `op-gate` until
you choose to rename it. Three things move.

1. Rename the registry file:
   `mv ~/.config/nanoclaw/op-gate-instances.json ~/.config/nanoclaw/op-gateway-instances.json`
   (`new-instance.sh` does it for you if you add an instance first).
2. Restart NanoClaw. The module migration renames `op_gate_*` to `op_gateway_*`, carrying
   every attachment, grant and recorded-token row; nothing is re-granted and no bearer changes.
3. Give the instance the files the scripts now expect, so it can be restarted later. The old
   `op-gate/.env` and `op-gate/compose.yaml` are gone:
   - `data/op-gateway-<n>/instance.env` with `INSTANCE`, `ONECLI_CA_FILE`,
     `OP_GATEWAY_POLICY_DIR` and `OP_GATEWAY_STATE_DIR` set to the paths the registry already
     names for that instance;
   - `data/op-gateway-<n>/proxy.env`, mode 600, with `OP_GATEWAY_PROXY_URL` copied from the
     old `.env` (same OneCLI agent, same token: do not mint a new one).

   `gateway-up.sh <n>` then recreates the container under its new name, on the renamed
   environment variables. Renaming it is a visible change: the container becomes
   `op-gateway-<n>`, so the instance's `hostname` in the registry and the shim's default URL
   (`mounts/op-gateway-<n>/op`) must change with it, `op-gateway-<n>` must join
   `GATEWAY_SKIP_VERIFY_HOSTS`, and each attached group needs `ncl op-gateway attach` re-run (for
   the new shim mount and bearer host pattern) and a restart. Leaving the old names in place
   is supported; mixing them is what breaks.

Likewise, an install whose Connect server ran under a per-instance name keeps that name in
its own compose project until you move it to the shared `op-connect` (section 1.2).

## 2. Per group

```
ncl op-gateway attach --group <id> --instance <n>
ncl groups restart --id <id>                      # the container picks up the shim
ncl op-gateway grant op://<vault>/<item>[/<field>] --group <id>
ncl op-gateway list --group <id>                     # state should be active
```

Add [agent-instructions.md](agent-instructions.md) (BEGIN to END markers) to the
group's `instructions.prepend.md`, then restart the group again so it is composed in.
Have the agent confirm with `[ -n "$(/workspace/extra/op-gateway/op read op://…)" ] && echo present`.

## 3. Operations

### Rotate the Connect token (before it expires; the sweep reminds 10 days ahead)

1. `op-gateway/scripts/connect-token.sh <n> --server <connect server>` mints the new
   token (today's date in its name), stores it as a new OneCLI secret, attaches it and
   removes the old secret. Reads switch to the new token at once; no restart.
2. `ncl op-gateway record-token --instance <n> --expires <new expiry>`.
3. Have one group read a granted reference, then delete the old token:
   `export OP_ACCOUNT=<account>; op signin && op connect token delete <old token id> --server <server>`.

### Add a vault

A token's vaults are fixed when it is minted.

1. `op connect vault grant --server <server> --vault <vault>` if the server can't see it yet.
2. Rotate the Connect token (above), minting the new one with **all** the vaults (update `OP_CONNECT_VAULTS` in `data/op-gateway-<n>/instance.env` first).
3. Add the vault's name and UUID to the instance's `vaults` in `op-gateway-instances.json`. Until
   then, `grant` refuses references to it.

### Rotate a group's bearer

`ncl op-gateway rotate-bearer --group <id>`. The old bearer stops working at op-gateway's
next policy reload (within a second); the new one is injected from the next request.
No restart is needed.

### Revoke

`ncl op-gateway revoke <grant id | ref> --group <id>`. Effective within a few seconds.

## 4. Teardown

Per group: `ncl op-gateway detach --group <id>` (drops its grants, its bearer secret and
the shim mount), remove the op-gateway block from its `instructions.prepend.md`, and
restart it. `ncl groups delete` drops the group's rows itself; the module's sweep removes it
from the policy and deletes its bearer secret within about 10 s.

Per instance, in this order:

1. Detach every group (`ncl op-gateway list --group <id>` shows the attachment).
2. `ncl op-gateway remove-instance --instance <n>` (refused while groups are attached).
3. `op-gateway/scripts/gateway-up.sh <n> down`. Take op-connect down
   (`op-gateway/scripts/connect-up.sh down`) only when the last instance is going.
4. Detach and delete the `op-connect-token-<n>` secret in OneCLI, then delete the `op-gateway-<n>` agent.
5. `export OP_ACCOUNT=<account>; op signin && op connect token delete <token id> --server <server>`
   — this instance's token only (and `op connect server delete <server>` if the server goes too).
6. Drop `op-gateway-<n>` from `~/.onecli/docker-compose.override.yml` (and `op-connect`
   only if Connect went too), and recreate the gateway with the operator's OK.
7. Remove `data/op-gateway-<n>` and `mounts/op-gateway-<n>` once nothing references them
   (and `data/op-connect` if Connect went too).

## Debugging

Three places tell you what happened. Start with the one nearest the symptom.

### `ncl op-gateway list --group <id>`

Each grant has a `state`:

| State | Meaning | Fix |
|---|---|---|
| `pending` | op-gateway has not resolved the grant yet (just granted, or op-gateway is down or retrying a transient `op` failure). Matches nothing. | Wait a few seconds and list again. If it stays, check that op-gateway is running and its logs. |
| `active` | Pinned to a vault and item UUID; readable. | — |
| `name_changed` | The item or vault was renamed. Still readable under the names it was granted as; `renamed_to` shows the new names. The operator is notified once. | Revoke and grant under the new name if you want the new name to work. |
| `needs_regrant` | The pinned item is gone: deleted, or replaced by a new item with the same name (new UUID). Reads get `403 re-grant needed`. The grant is never moved to the new item. | Revoke and grant again. |
| `not_found` | A grant by name that names no item in a served vault. Never readable. | Check the vault and item names, the instance's `vaults`, and that the Connect token covers that vault; revoke and grant again. |
| `ambiguous` | A grant by name whose title matches more than one item. Never readable. | Grant by item UUID instead, or rename one item. |

`attachment: null` means the group is not attached, so its agent has no shim and no
bearer.

### `data/op-gateway-<n>/state/status.json`

Written by op-gateway only. `load.ok` is `false`, with `load.error`, when the policy
can't be parsed or its file or directory is group- or world-writable; op-gateway keeps the
last good policy (or starts with none) and the op-gateway sweep tells the operator once. Each
grant entry carries the `state` above plus its UUIDs and current names.

### Audit lines: `docker logs op-gateway-<n>`

One JSON line per request on stdout: `time, group, ref, item_uuid, result, reason`.
Never the value. Filter with, for example,
`docker logs op-gateway-<n> 2>/dev/null | jq -c 'select(.group=="<id>")'`.

| `result` | `reason` | Meaning |
|---|---|---|
| `allowed` | *(empty)* | A granted read; the value was returned. |
| `allowed` | `name_changed` | A granted read of a renamed item (state `name_changed`). |
| `allowed` | `list` | `GET /v1/allowed`: the caller listed its own grants. |
| `denied` | `unauthenticated` | No bearer, or one op-gateway doesn't know: the group isn't attached, its bearer was rotated or detached, or OneCLI didn't inject it (check the group's OneCLI grants for host `op-gateway-<n>`). HTTP 401. |
| `denied` | `rate_limited` | Over `OP_GATEWAY_RATE_LIMIT` requests a minute. HTTP 429. |
| `denied` | `invalid_ref` | Not a well-formed `op://vault/item/field` reference, or more than one `ref`. HTTP 403 `not granted`. |
| `denied` | `not_granted` | No grant of this group matches the reference. HTTP 403 `not granted`. |
| `denied` | `not_found` | The item is granted, but the field (or section) doesn't exist on it. HTTP 403 `not granted`. |
| `denied` | `needs_regrant` | The granted item is gone. HTTP 403 `re-grant needed`. |
| `error` | `op_error` | `op` failed or timed out reading a granted item. HTTP 502. Usually the Connect token: expired, not attached to op-gateway's OneCLI agent, not covering the vault, or the TLS override is missing for `op-connect`. Or the container is out of pids (see "Common symptoms"). |
| `event` | `name_changed` / `needs_regrant` | The recheck found a granted item renamed or gone. Logged once per change, with the grant's ref. |
| `denied` | `forbidden` | A path or method outside the read-only API (anything but `GET` on `/healthz`, `/v1/allowed` or `/v1/read`), or a request with a body or upgrade. HTTP 403 `forbidden`. Logged with `request` (method and path, never the query) instead of `ref`; `op` never runs. `group` is set only if the bearer was valid. |

A malformed request line gets a 400 from the HTTP server before op-gateway sees it, so it has no audit line.

### Common symptoms

- `op (op-gateway): this group is not wired to op-gateway (unauthorized)` in the agent:
  `unauthenticated` above. Attach the group, or restart it after attach.
- `op (op-gateway): request failed (curl exit …)`: the agent can't reach op-gateway through
  the gateway. Check op-gateway-<n> is up on `onecli_onecli` and that the TLS override lists
  `op-gateway-<n>`.
- Every read `op_error`: run the heartbeat in 1.2, then check the Connect token secret
  is attached to op-gateway's agent and not expired (`ncl op-gateway record-token` keeps the
  reminder honest).
- Every read `op_error` and every grant `lookup failed, retrying in 30s`, while op-connect
  answers the heartbeat: the instance may be out of pids. `docker exec op-gateway-<n> sh -c true`
  says `Cannot fork`, and `docker stats --no-stream op-gateway-<n>` shows PIDS at the
  `pids_limit`. Restart the instance (`gateway-up.sh <n>`; policy and state are mounted, so
  nothing is lost) and check the container has `init: true` (`docker inspect -f
  '{{.HostConfig.Init}}' op-gateway-<n>` prints `true`).

## Certificates beyond one host

This setup uses self-signed certificates on an internal Docker network and has the
gateway skip verification for exactly `op-connect` and each `op-gateway-<n>`. For wider use (other
hosts, other operators, or anything off that network), move both to **publicly valid
certificates** (for example Let's Encrypt with a DNS-01 challenge on a real name, set
with `OP_GATEWAY_TLS_CERT` and `OP_GATEWAY_TLS_KEY` for op-gateway) and remove them from the
skip list.
