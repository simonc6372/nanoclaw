# Migrating from per-group vaults to op-gateway

This applies to groups wired with the older pattern. Each of those groups has:

- its own vault;
- its own vault-scoped Connect token, held as a OneCLI secret on host `op-connect`;
- the real `op` binary mounted into its container.

Migrating moves those groups onto one op-gateway instance. Each group still reads
only its own vault's items, using the same `op://<vault>/<item>/<field>` refs
it already uses. On the agent side:

- **The shim.** `op` becomes the op-gateway shim at `/workspace/extra/op-gateway/op`,
  which only does `op read [-n] <ref>`. `op run`, `op item get` and every other
  subcommand stop working, so check what each group relies on before migrating
  it.
- **The instructions.** They carry the op-gateway block in place of the
  `op-references` block.
- **Access becomes a snapshot.** A vault-scoped token reads every item in the
  vault, including items added later. After migrating, each item added later
  needs its own grant (`ncl secrets grant`).

There are two tools:

- `migrate.sh`: checks, attaches and grants. It never revokes, deletes or
  unmounts anything.
- `swap-instructions.sh <instructions.prepend.md>`: replaces the
  `op-references` block with the op-gateway block (`../agent-instructions.md`). It
  is safe to re-run.

Run both on the NanoClaw host from the repo root. Every line of output is a
check id, PASS or FAIL, and a detail. No secret value is ever printed. As with
every host `op` step (RUNBOOK, "Rules for every step"), run
`export OP_ACCOUNT=<account>` first.

## Env file

```sh
INSTANCE=main
# <group id>=<vault name>, space separated. Vault names may not hold a space or a /.
MIGRATE="ag-1111…=team-alpha ag-2222…=team-beta"
# For `retired`: <group id>=<old Connect token id>,<old OneCLI secret id>
OLD="ag-1111…=abc…,1f2e… ag-2222…=def…,3d4c…"
CONNECT_SERVER=<the Connect server the old tokens were minted on>
# Optional: VAULT_PREFIX=nano-  NCL=bin/ncl  OP=op  OP_GATEWAY_CONTAINER=<default: the instance hostname>
#           INSTANCES_FILE=~/.config/nanoclaw/op-gateway-instances.json  CONNECT_URL=…
```

## Order

If the old tokens are close to expiry, either rotate them first or migrate
before they lapse. A group loses its secrets when its token expires.

1. **Add every vault to the instance.** Follow "Add a vault" in
   [the runbook](../RUNBOOK.md). Rotate op-gateway's Connect token so that it
   covers all the vaults, then list each vault's name *and* UUID in the
   instance's `vaults`.
2. **`migrate.sh plan`** is read-only. It confirms that every vault is readable
   and served, and that every group is free to attach.
3. **`migrate.sh grant`** attaches each group and grants it every item of its
   vault as `op://<vault name>/<item title>`.
   - Grants are item-level and pinned to the item's UUID.
   - They use names because, under Connect, an item read doesn't return its
     vault name. The agent's name refs only match if the grant carries the
     names.
   - A vault with two items of the same title is refused: rename one first.
4. **Restart each group** (`ncl groups restart --id <id>`). It picks up the
   shim mount and the bearer. Its old token and real `op` are still in place
   at this point, so nothing breaks.
5. **`migrate.sh verify`** shows that each group:
   - reads every item of its own vault through the shim, getting the same
     value the host reads;
   - is refused the other groups' items;
   - has no direct route to Connect.
6. **Retire the old wiring by hand, one group at a time.** None of these steps
   can be undone, so get the operator's OK first.
   1. In OneCLI, detach the group's old Connect-token secret from its agent,
      then delete the secret.
   2. Revoke the token in 1Password:
      `op connect token delete <token id> --server <server>`. To find the id,
      run `op connect token list --server <server>`.
   3. Stop mounting the real `op`.
      - If the group has a mount of its own for it, remove it with
        `ncl groups config remove-mount --id <group> --host <host path> --container <container path>`.
      - If `op` shares a directory with other tools, delete `op`, `op.bin` and
        `op.pre-*` from that directory and keep everything else. Check first
        that no other group uses the directory.
      - Don't run the old teardown's `op connect vault revoke`. op-gateway's token
        now reads the vault through the same Connect server.
   4. Run `swap-instructions.sh groups/<folder>/instructions.prepend.md`, then
      restart the group.
7. **`migrate.sh retired`** runs the `verify` checks again and adds checks that
   nothing old is left.
8. **Update your record of wired groups**, such as the "Wired groups" table in
   `wiring/<host>/README.md`. Point each group at the instance and drop its old
   token ids and secret ids.

## Checks

If a group's `vault-<s>` check fails, that group's later checks are skipped.

| Check | Mode | Passes when |
|---|---|---|
| `preflight-op` | all | the 1Password CLI is signed in |
| `preflight-instance` | all | the instance is in the registry and its op-gateway container is running |
| `vault-<s>` | all | the vault is readable, its item titles are unique, and the instance's `vaults` lists both its name and its UUID |
| `attachable-<s>` | plan | the group is unattached, or already attached to this instance |
| `attach-<s>` | grant | the group is attached to the instance (idempotent) |
| `grant-<s>` | grant | every item of the vault has an `active` whole-item grant for the group. A field-level grant doesn't count. An existing grant of the same ref that isn't `active` fails the check |
| `shim-<s>` | verify, retired | the group's `op` is the op-gateway shim |
| `reads-own-<s>` | verify, retired | for each item's probe field, the shim's value equals the host's. The detail counts any items with no uniquely labelled field; those are not read |
| `isolated-<s>-from-<o>` | verify, retired | each of the other group's probe refs prints nothing and says "not granted". Fails if `reads-own-<o>` failed, because the ref list is then incomplete |
| `no-connect-direct-<s>` | verify, retired | bypassing the proxy, Connect doesn't answer the group with a 200 |
| `no-connect-token-<s>` | retired | Connect rejects the group's calls through OneCLI with its own 401, so no token is injected |
| `token-revoked-<s>` | retired | the group's old token from `OLD` is gone from `op connect token list` or listed as `REVOKED` (a deleted token stays listed) |
| `secret-deleted-<s>` | retired | the group's old secret from `OLD` is no longer in `onecli secrets list` (only ids are read) |
| `no-real-op-<s>` | retired | no `op`, `op.bin` or `op.pre-*` file or symlink is under `/workspace/extra`, other than the shim or a byte-identical copy of it |
| `instructions-<s>` | retired | `instructions.prepend.md` has the op-gateway block and no `op-references` block |

`<s>` is the vault name without `VAULT_PREFIX`, if one is set. An item's probe
field is its first field that has a value and a unique label.
