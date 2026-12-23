---
name: add-1password-instance
description: Create an op-gateway instance on an install that already has /add-1password. Used for the first instance (as phase 5 of that skill) and for every later one. Each instance reads the install's single 1Password Connect server with its own read-only token, scoped to its own vaults, so instances cannot read each other's vaults. Use when the user wants a second, third, ... set of vaults kept apart by a separate credential, or a separate gateway for different agent groups.
---

# Add an op-gateway instance

> A group attached to an instance receives the plaintext values it is granted. See
> `/add-1password`'s [`references/trust-boundaries.md`](../add-1password/references/trust-boundaries.md)
> for what that means and how to split instances by sensitivity.

`/add-1password` installed the code and brought up the install's single op-connect
server; this skill creates an instance on it. It is phase 5 of that skill for the **first**
instance, and the whole procedure for every later one — deliberately the same path both
times, so the one the first install depends on cannot rot. Each instance is an op-gateway
reading through that **same** op-connect, with its own OneCLI agent and its own read-only
Connect token minted for its own vaults. That token, attached to that agent alone, is what keeps one
instance's vaults out of another's reach; within an instance, `ncl op-gateway grant` decides
which group may read which item. A group attaches to one instance.

Nothing is installed here: this skill runs the instance scripts the first skill copied in.

```nc:run effect:check
test -x op-gateway/scripts/new-instance.sh && test -f src/modules/op-gateway/index.ts && test -f data/op-connect/connect.env
```

If that fails, run `/add-1password` first (the last check is op-connect's settings).

## Pick the instance name

`<n>` is `1` for the first instance, then the next number (2, 3, …) or a short name
(`finance`). It names the container
`op-gateway-<n>`, the OneCLI agent `op-gateway-<n>` and the secret `op-connect-token-<n>`.
List what exists:

```bash
jq -r '.instances[].name' ~/.config/nanoclaw/op-gateway-instances.json
docker ps --format '{{.Names}}' | grep -E '^op-(gateway|connect)'
```

## Vaults

The vaults you give here are the ones the instance's Connect token is minted for, and that
is what the instance serves; the registry does not list them. To change them later use
`ncl op-gateway add-vault|remove-vault` (or `op-gateway/scripts/set-vaults.sh`), which
replaces the token. The instance's vaults must be ones the account's Connect server was granted. If a vault is
new to the install, grant it to that server first, then come back:

```bash
export OP_ACCOUNT=$(grep ^OP_ACCOUNT= data/op-connect/connect.env | cut -d= -f2)
eval $(op signin --account "$OP_ACCOUNT") && op connect vault grant --server <connect server> --vault <vault>
```

```nc:prompt instance validate:^[a-z0-9][a-z0-9_-]{0,30}$
Instance number or short name for the new instance (for example 2).
```

```nc:prompt vaults validate:^[^,\s][^,]*(,[^,]+)*$
The vaults this instance may read, comma separated, each by name or UUID. A name may
contain spaces; a name containing a comma must be given as its UUID instead.
Example: finance,abcdefghijklmnopqrstuvwxyz
```

```nc:prompt server validate:^.+$
The name of the 1Password Connect server (the same one the install already uses).
```

## Bring it up

This instance's shim directory, `mounts/op-gateway-<n>`, has to be under an allowed root
or the containers of every group attached to it refuse to start. `/add-1password`
adds that root, so this normally reports that it is already covered and changes nothing;
it is here because a later instance may be created long after, on a host whose allowlist
has since been edited:

```nc:run effect:step
op-gateway/scripts/allow-shim-mount.sh
```

Prepare directories, shim, `instance.env`, the registry entry and the gateway's TLS-skip
entry for `op-gateway-<n>` (earlier hosts are kept):

```nc:run effect:external
op-gateway/scripts/new-instance.sh {{instance}} --vaults "{{vaults}}"
```

If the script printed a `docker compose up -d` line for the OneCLI gateway, ask the user
before running it: it recreates the gateway and briefly interrupts every agent's
credentialed requests. Run `sudo chown 999 data/op-gateway-<n>/state` too if it asked.

Create the OneCLI agent `op-gateway-<n>`, mint a read-only token for this instance's vaults,
store it as `op-connect-token-<n>` for that agent only, and record its expiry.

This mints a Connect token, so it needs a live `op` session — which belongs to the shell
that created it, not to an agent's. The operator runs it:

```nc:operator
In a terminal on the NanoClaw host:

    eval $(op signin --account <your account>.1password.com)
    cd <this checkout>
    op-gateway/scripts/connect-token.sh {{instance}} --server {{server}}

It mints a read-only token scoped to this instance's vaults, attaches it to this
instance's OneCLI agent alone, deletes the previous one, and records the expiry so the
host can warn you ten days before it lapses. Tell me the last line it printed.
```

```nc:run effect:external
op-gateway/scripts/gateway-up.sh {{instance}}
```

```nc:run effect:check
sleep 3 && jq -e '.load.ok == true' data/op-gateway-{{instance}}/state/status.json >/dev/null
```

No NanoClaw restart is needed: the host reads the registry file on each `ncl op-gateway` call
and sweep. Then wire groups as in `/add-1password`
(`ncl op-gateway attach --group <id> --instance <n>`, restart the group, `ncl op-gateway grant …`).
A group already attached to another instance must be detached first (`ncl op-gateway detach`),
which drops its grants there.

## Troubleshooting

- Re-running a script is safe: `new-instance.sh` refuses an instance that exists; the others
  recreate their containers, and `connect-token.sh` rotates that instance's token.
- **`op connect token create` refuses a vault:** the Connect server was not granted it — see
  Vaults above.
- **"op is not signed in":** the script was run from a shell without the session, which is
  what happens when an agent runs it. Sign in and run it in that same terminal:
  `eval $(op signin --account <acct>.1password.com)`. A session lapses after about 30
  minutes idle; a host with the 1Password desktop app approves each call instead and never
  shows this.
- Reads failing for the new instance only: check `onecli agents grants list --id <agent id>`
  lists `op-connect-token-<n>`, and that the OneCLI gateway's TLS-skip list holds
  `op-gateway-<n>`. More in `op-gateway/RUNBOOK.md` (Debugging).
