---
name: add-1password
description: Add per-group 1Password item grants on top of the OneCLI gateway (needs /add-onecli; this is not a gateway provider). Agent groups read only the 1Password items an operator grants them, over a 1Password Connect server, through the OneCLI gateway. Installs the host module, the `ncl op-gateway` commands, the Go op-gateway service, the Connect compose stack and the instance scripts, then brings up op-connect and instance 1. Use when the user wants agents to use 1Password secrets, per-group grants, or a 1Password Connect server. Further instances use /add-1password-instance.
---

# Add 1Password item grants

> **This skill relaxes a NanoClaw security guarantee.** `docs/SECURITY.md` §4 says real
> credentials never enter containers. Here, a group receives the **plaintext** value of every
> 1Password item or field it is granted, and a compromised or prompt-injected agent can leak
> it. Read [`references/trust-boundaries.md`](references/trust-boundaries.md) before you
> install this skill or grant anything.

Agents never hold a 1Password credential. A group that is **attached** to an op-gateway
instance gets a shim `op` that can only `op read`, and only for the items and fields an
operator **granted** it with `ncl op-gateway grant`:

```
agent `op read` shim ─▶ OneCLI gateway ─(injects the group's bearer)─▶ op-gateway-<n>
op-gateway-<n> ─real `op read`─▶ OneCLI gateway ─(injects token <n>)─▶ op-connect ─▶ vaults
```

The install has **one op-connect server** (`op-connect-api` and `op-connect-sync`), for one
1Password account and the vaults that account's Connect server was granted. Reading through
it are **one or more op-gateway instances**, named `1`, `2`, `finance`, …. Each instance has
its own OneCLI agent and its own read-only Connect token, minted for that instance's vaults
alone, so one instance cannot read another's vaults even though both call the same
op-connect. A group attaches to exactly one instance.

Five phases: check the host tools, create two things in 1Password, install the code,
bootstrap the Connect server, then create instance `1` — which is
`/add-1password-instance`, the same skill every later instance uses. Reference:
`op-gateway/README.md`; procedures and debugging: `op-gateway/RUNBOOK.md`.

`op` is needed at three moments and an `op` session belongs to one shell, so the steps
that touch it are the operator's to run, not an agent's.

The whole stack on the host, once an instance is up: Postgres and OneCLI (the credential
gateway, from `/add-onecli`), plus `op-connect-api`, `op-connect-sync` and `op-gateway-1`.

## Phase 1 — software prerequisites

These are inline checks, not a script: the payload is not installed yet, so there is
nothing in `op-gateway/scripts/` to call. Each one must pass before going on.

**OneCLI is the selected gateway** (`/add-onecli` installed, `NANOCLAW_GATEWAY_PROVIDER=onecli`):

```nc:run effect:check
grep -q 'export interface ProviderGrantOptions' src/gateway-providers/onecli.ts && grep -q '^NANOCLAW_GATEWAY_PROVIDER=onecli' .env
```

**The host tools**: Docker with a reachable daemon, Go (the service's tests), `jq`,
`openssl`, and the 1Password CLI:

```nc:run effect:check
docker info >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 && command -v go >/dev/null && command -v jq >/dev/null && command -v openssl >/dev/null && command -v op >/dev/null
```

**The mount allowlist** must exist and parse. NanoClaw's own setup writes it; this skill
does not create it, and while it cannot be parsed every additional mount is blocked:

```nc:run effect:check
test -f ~/.config/nanoclaw/mount-allowlist.json && jq -e 'has("allowedRoots") and (.allowedRoots | type == "array")' >/dev/null ~/.config/nanoclaw/mount-allowlist.json
```

A fresh install ships it with `allowedRoots: []`, which is fine here — phase 3 adds the
read-only root for the shim directories. Only a missing or corrupt file stops us.

`op` does **not** need to be signed in yet. It is needed at three moments, each in a
later phase, and `connect-bootstrap.sh` checks for the session itself.

## Phase 2 — what to create in 1Password

Tell the user to create these two things, and only these two. The TLS pair is **not**
theirs to make: phase 4 generates it and stores it in the item.

```nc:operator
In 1Password, create the Connect server — 1Password.com → Developer → Connect
servers → New. Grant it every vault any instance will read.

That is all you create. 1Password itself saves an item holding the server's
1password-credentials.json (category "Document", named like "<server> Credentials
File"); the setup reads the file from that item, so you do not need to make one or
attach anything. Keep it in a vault the Connect server does NOT serve, so the
server cannot read its own credentials — where 1Password puts it is normally fine.

Then note three things: the account's sign-in address (for example
example.1password.com), that item's URI at the item level (for example
op://Employee/my-connect Credentials File — quote it, the name has spaces), and
the name you gave the Connect server.

For each vault an instance will read, you will also need its name and its UUID
(`op vault list`), because grants are made by name and pinned by UUID.
```

The TLS pair is generated and stored for you in phase 4 — never created by hand.
It goes into the same item: a Document item carries custom fields alongside its
attachment, so nothing extra is needed. Pass `--tls-item op://<vault>/<item>` only
if you would rather keep the pair on an item of its own.

## Phase 3 — install the payload

Copy the module, the `ncl op-gateway` resource, the Go service, the compose files, the
scripts and the operator docs into their normal paths. The module's central-DB tables are
described in this skill's `references/op-gateway-db.md`.

```nc:copy
payload/op-gateway/acceptance/README.md -> op-gateway/acceptance/README.md
payload/op-gateway/acceptance/deploy-test.sh -> op-gateway/acceptance/deploy-test.sh
payload/op-gateway/acceptance/run.sh -> op-gateway/acceptance/run.sh
payload/op-gateway/agent-instructions.md -> op-gateway/agent-instructions.md
payload/op-gateway/compose/connect.yaml -> op-gateway/compose/connect.yaml
payload/op-gateway/compose/gateway.yaml -> op-gateway/compose/gateway.yaml
payload/op-gateway/Dockerfile -> op-gateway/Dockerfile
payload/op-gateway/drift_test.go -> op-gateway/drift_test.go
payload/op-gateway/gate_test.go -> op-gateway/gate_test.go
payload/op-gateway/go.mod -> op-gateway/go.mod
payload/op-gateway/hardening_test.go -> op-gateway/hardening_test.go
payload/op-gateway/main.go -> op-gateway/main.go
payload/op-gateway/onecli-override.yaml.tmpl -> op-gateway/onecli-override.yaml.tmpl
payload/op-gateway/pids_test.go -> op-gateway/pids_test.go
payload/op-gateway/README.md -> op-gateway/README.md
payload/op-gateway/RUNBOOK.md -> op-gateway/RUNBOOK.md
payload/op-gateway/scripts/allow-shim-mount.sh -> op-gateway/scripts/allow-shim-mount.sh
payload/op-gateway/scripts/connect-bootstrap.sh -> op-gateway/scripts/connect-bootstrap.sh
payload/op-gateway/scripts/connect-token.sh -> op-gateway/scripts/connect-token.sh
payload/op-gateway/scripts/connect-up.sh -> op-gateway/scripts/connect-up.sh
payload/op-gateway/scripts/gateway-up.sh -> op-gateway/scripts/gateway-up.sh
payload/op-gateway/scripts/lib.sh -> op-gateway/scripts/lib.sh
payload/op-gateway/scripts/new-instance.sh -> op-gateway/scripts/new-instance.sh
payload/op-gateway/scripts/onecli-skip-verify.sh -> op-gateway/scripts/onecli-skip-verify.sh
payload/op-gateway/scripts/set-vaults.sh -> op-gateway/scripts/set-vaults.sh
payload/op-gateway/shim/op -> op-gateway/shim/op
payload/op-gateway/testdata/fakeop/op -> op-gateway/testdata/fakeop/op
payload/op-gateway/testdata/fixtures/policy.json -> op-gateway/testdata/fixtures/policy.json
payload/op-gateway/testdata/fixtures/status.json -> op-gateway/testdata/fixtures/status.json
payload/src/cli/resources/op-gateway.test.ts -> src/cli/resources/op-gateway.test.ts
payload/src/gateway-providers/onecli-secrets.ts -> src/gateway-providers/onecli-secrets.ts
payload/src/gateway-providers/onecli-secrets.test.ts -> src/gateway-providers/onecli-secrets.test.ts
payload/src/cli/resources/op-gateway.ts -> src/cli/resources/op-gateway.ts
payload/src/modules/approvals/operator-notice.test.ts -> src/modules/approvals/operator-notice.test.ts
payload/src/modules/approvals/operator-notice.ts -> src/modules/approvals/operator-notice.ts
payload/src/modules/op-gateway/db/migrations.ts -> src/modules/op-gateway/db/migrations.ts
payload/src/modules/op-gateway/docs.test.ts -> src/modules/op-gateway/docs.test.ts
payload/src/modules/op-gateway/index.ts -> src/modules/op-gateway/index.ts
payload/src/modules/op-gateway/instances.ts -> src/modules/op-gateway/instances.ts
payload/src/modules/op-gateway/instructions.ts -> src/modules/op-gateway/instructions.ts
payload/src/modules/op-gateway/integration.test.ts -> src/modules/op-gateway/integration.test.ts
payload/src/modules/op-gateway/lifecycle.ts -> src/modules/op-gateway/lifecycle.ts
payload/src/modules/op-gateway/onecli.ts -> src/modules/op-gateway/onecli.ts
payload/src/modules/op-gateway/pins.test.ts -> src/modules/op-gateway/pins.test.ts
payload/src/modules/op-gateway/policy.ts -> src/modules/op-gateway/policy.ts
payload/src/modules/op-gateway/released.ts -> src/modules/op-gateway/released.ts
payload/src/modules/op-gateway/set-vaults-script.test.ts -> src/modules/op-gateway/set-vaults-script.test.ts
payload/src/modules/op-gateway/status.ts -> src/modules/op-gateway/status.ts
payload/src/modules/op-gateway/store.ts -> src/modules/op-gateway/store.ts
payload/src/modules/op-gateway/sweep-timer.test.ts -> src/modules/op-gateway/sweep-timer.test.ts
payload/src/modules/op-gateway/sweep.test.ts -> src/modules/op-gateway/sweep.test.ts
payload/src/modules/op-gateway/sweep.ts -> src/modules/op-gateway/sweep.ts
payload/src/modules/op-gateway/sync.ts -> src/modules/op-gateway/sync.ts
payload/src/modules/op-gateway/vaults.ts -> src/modules/op-gateway/vaults.ts
```

The scripts and the shim must be executable:

```nc:run
chmod +x op-gateway/scripts/*.sh op-gateway/shim/op op-gateway/acceptance/*.sh op-gateway/testdata/fakeop/op
```

**Let agent containers mount the shim.** `ncl op-gateway attach` gives a group a read-only
mount of `mounts/op-gateway-<n>`, and `src/modules/mount-security` rejects any mount that
is not under an allowed root. Without this the attach in phase 5 succeeds and the group's
next container then refuses to start — far from the cause. This creates `mounts/` (a root
whose directory is absent is skipped, so it must exist) and adds it read-only, unless some
existing root already covers it:

```nc:run effect:step
op-gateway/scripts/allow-shim-mount.sh
```

`src/gateway-providers/onecli-secrets.ts` is this skill's own client for OneCLI's secrets
and grants API — creating a group's bearer, storing an instance's Connect token, attaching
each to one agent. It builds on `/add-onecli`'s `onecli.ts` and is not part of it.

## Register the module

The skill edits no existing NanoClaw file. Its tables reference `agent_groups` with
`ON DELETE CASCADE`, so core's `ncl groups delete` drops a group's attachment and grants
unchanged; the module's own sweep (every 10 s, started from `onHostStart`) then removes
the group from its instance's policy and deletes its OneCLI bearer secret. The resource
adds `op-gateway` to `GROUP_SCOPE_RESOURCES` itself.

Two import lines register the module (its migrations and sweep) and the `ncl op-gateway` resource.

```nc:append to:src/modules/index.ts
import './op-gateway/index.js';
```

```nc:append to:src/cli/resources/index.ts
import './op-gateway.js';
```

## Validate

```nc:run effect:build
pnpm run build
```

```nc:run effect:test
pnpm exec vitest run src/modules/op-gateway src/cli/resources/op-gateway.test.ts src/gateway-providers/onecli-secrets.test.ts src/modules/approvals/operator-notice.test.ts src/db/migrations
```

```nc:run effect:test
(cd op-gateway && go vet ./... && go test ./...)
```

## Restart NanoClaw

The host loads the module and its migrations at start.

```nc:run effect:restart
bash setup/lib/restart.sh
```

## Phase 4 — bootstrap 1Password and start op-connect

Collect the three answers from phase 2.

```nc:prompt account validate:^[a-z0-9.-]+\.1password\.(com|eu|ca)$
The 1Password account sign-in address (for example example.1password.com).
```

```nc:prompt item validate:^op://[^/]+/[^/]+$
The item-level URI of the 1Password item holding the Connect server's 1password-credentials.json — normally the Document item 1Password created with the server (for example op://Employee/my-connect Credentials File).
```

```nc:prompt server validate:^.+$
The name of the 1Password Connect server.
```

Everything `op` does at install time happens in the next step, in one run, so one sign-in
covers all of it. The operator must run it themselves: an `op` session lives in the shell
that created it and is not inherited by an agent's shell.

```nc:operator
Run this yourself, in a terminal on the NanoClaw host:

    eval $(op signin --account {{account}})
    cd <this checkout>
    op-gateway/scripts/connect-bootstrap.sh --account {{account}} --item "{{item}}"

Quote the item reference: its name usually contains spaces.

It resolves the item to its UUID, checks 1password-credentials.json can be read from it
(a Document holds the file as its content, any other category as an attachment — it
handles both), then generates the TLS pair for the host name op-connect and stores it in
the item's `server` section. You do not create or paste that pair. It is written with
`op item edit` field assignments, which touch only the two fields they name, then read
back and compared byte for byte, and the attachment is confirmed still on the item.

Re-running is safe: the same two fields are reused rather than duplicated, and an
existing pair that is still valid for op-connect is kept unless you pass `--rotate`.

Tell me the last line it printed. If it says op is not signed in, the sign-in above did
not reach this shell; run both commands in the same terminal.
```

Confirm it recorded the references (no secret is stored in this file):

```nc:run effect:check
grep -q '^OP_CONNECT_ITEM=' data/op-connect/connect.env
```

If the script printed a `docker compose up -d` line for the OneCLI gateway, ask the user
before running it: it recreates the gateway, which briefly interrupts every agent's
credentialed requests.

Start the Connect server. It reads the credentials and TLS pair from the item at every
start, so this also needs the signed-in shell:

```nc:operator
In that same terminal:

    op-gateway/scripts/connect-up.sh

The credentials and TLS pair go from 1Password straight into the containers, never to
disk, which is why op-connect needs your session every time it starts.
```

Check it answers on the gateway network (the response is a single `.`):

```nc:run effect:check
docker run --rm --network onecli_onecli docker.io/curlimages/curl:8.24.0@sha256:7e4453d5b75226300a567e6b7b865d8c0da503d1550bbf5cd57849d69c8d9d4c -sk https://op-connect:8443/heartbeat | grep -q .
```

## Phase 5 — create instance 1

An instance is created the same way whether it is the first or the fifth, so this phase is
the `/add-1password-instance` skill — follow it now, with instance `1`. It prompts
for the instance name and its vaults, prepares the directories, shim, registry entry and
empty policy, mints the instance's read-only Connect token (the third moment `op` is
needed, so again in the operator's signed-in shell), and starts `op-gateway-1`.

Using one skill for every instance is deliberate: the first instance exercises the same
path as every later one, so that path cannot rot.

## Use it

```
ncl op-gateway attach --group <id> --instance <n>        # bearer in OneCLI, shim mount, policy, instructions
ncl groups restart --id <id>                          # the container picks up the shim and instructions
ncl op-gateway grant op://<vault>/<item>[/<field>] --group <id>
ncl op-gateway list --group <id>                         # state should become active
ncl op-gateway list --all                                # operator: every group's grants and attachments
ncl op-gateway list --item op://<vault>/<item>[/<field>] # operator: which groups can read it
ncl op-gateway vaults [--instance <n>]                   # operator: the vaults an instance serves
ncl op-gateway add-vault <vault> --instance <n> [--server <connect server>]   # operator: serve another vault
ncl op-gateway remove-vault <vault> --instance <n>       # operator: stop serving one
```

An instance serves exactly the vaults its Connect token can read; op-gateway reports them
and `grant` checks against that report. `add-vault` and `remove-vault` mint a replacement
token, swap it into OneCLI and delete the earlier token (`op-gateway/scripts/set-vaults.sh`).
Minting needs an `op` session, which the host service does not have: from the host
they stop before changing anything and print the command to run from your signed-in shell.
On an install whose gateway runs as an older-named OneCLI agent, the first change exits 75
(`restart_needed`): run `op-gateway/scripts/gateway-up.sh <n>`, then delete the old agent.

`attach` adds the block in `op-gateway/agent-instructions.md` to the group's
`instructions.prepend.md`, and `detach` removes it; groups that are not attached never see
it. A group attaches to one instance only. The two-group acceptance run is `op-gateway/acceptance/README.md`.

## Troubleshooting

- **`op signin` hangs in a script:** it is waiting for the operator's approval. Approve it
  on the device, then re-run the same script; nothing was changed.
- **`op connect token create` refuses a vault:** the Connect server was not granted it. Run
  `op connect vault grant --server <server> --vault <vault>`, then re-run the script.
  (`add-vault` does this grant itself.)
- **`grant` says a vault "is not served":** the instance's token cannot read it. Add it with
  `ncl op-gateway add-vault <vault> --instance <n>`; `ncl op-gateway vaults` shows what is served.
- **`grant` says the instance "has not reported which vaults":** op-gateway is not running, or
  is an older build that does not report them. Start it (`op-gateway/scripts/gateway-up.sh <n>`);
  rebuild it after updating the skill.
- **Every read is `502 op read failed` (`op_error`):** the instance's Connect token. Check it
  is attached to the `op-gateway-<n>` OneCLI agent only, covers the vault, has not expired,
  and that the TLS-skip list in `~/.onecli/docker-compose.override.yml` lists `op-connect`.
- **`x509: unknown authority` in the op-gateway log:** `data/op-gateway-<n>/onecli-ca.pem` is
  unreadable by uid 999 or is the wrong certificate; it must be mode 644 and be the OneCLI
  gateway CA.
- **`Additional mount REJECTED` in the host log:** the shim directory is not under a root in
  the mount allowlist.
- **`ncl op-gateway` says the instance is unknown:** restart NanoClaw; check
  `~/.config/nanoclaw/op-gateway-instances.json`.
- More in `op-gateway/RUNBOOK.md` (Debugging).
