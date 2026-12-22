# Remove 1Password item grants

Every step is idempotent. Tear down each instance first (`op-gateway/RUNBOOK.md`, section 4,
or `add-1password-instance/REMOVE.md`), then detach any group still attached
(`ncl op-gateway detach --group <id>`, which removes its shim mount, its bearer and its
instructions block), and take op-connect down
(`op-gateway/scripts/connect-up.sh down`).

## 1. Drop the group-delete trigger

The module's trigger on `agent_groups` reads its tables; drop it before anything else so
`ncl groups delete` keeps working once the module is gone.

```bash
pnpm exec tsx scripts/q.ts data/v2.db "DROP TRIGGER IF EXISTS op_gateway_group_deleted"
```

## 2. Remove the two import lines

```bash
sed -i "/^import '\.\/op-gateway\/index\.js';$/d" src/modules/index.ts
sed -i "/^import '\.\/op-gateway\.js';$/d" src/cli/resources/index.ts
```

## 3. Remove the copied files

```bash
rm -rf op-gateway src/modules/op-gateway \
  src/cli/resources/op-gateway.ts src/cli/resources/op-gateway.test.ts \
  src/gateway-providers/onecli-secrets.ts src/gateway-providers/onecli-secrets.test.ts \
  src/modules/approvals/operator-notice.ts src/modules/approvals/operator-notice.test.ts
```

## 4. Leftover state

The central-DB tables (`op_gateway_attachments`, `secret_grants`, `op_gateway_instance_events`,
`op_gateway_connect_tokens`, `op_gateway_released`) stay; they are empty once every group is
detached and can be dropped by hand. `op_gateway_released` lists any OneCLI bearer secret of
a deleted group the sweep had not yet removed; delete those secrets in OneCLI first.
`~/.config/nanoclaw/op-gateway-instances.json`, `data/op-gateway-*` and
`data/op-connect` hold no secret after teardown; delete them (each instance's `state/`
is owned by uid 999, so that part needs `sudo rm -rf`).

Docker keeps op-connect's volume, which holds Connect's encrypted copy of the granted
vaults, and the images:

```bash
docker volume rm nanoclaw-op-connect_data
docker images --format '{{.Repository}}:{{.Tag}}' |
  grep -E '^(nanoclaw/op-gateway|1password/connect-(api|sync)):' | xargs -r docker image rm
```

In 1Password, delete the Connect server (`op connect server delete <server>`, which revokes
its tokens) and its credentials item.

The read-only allowed root this skill added for `mounts/` stays in
`~/.config/nanoclaw/mount-allowlist.json`. It is not removed automatically, because another
skill may have come to rely on it and silently narrowing the allowlist would break those
mounts instead. Drop the entry whose description names op-gateway (or run `/manage-mounts`)
once nothing else mounts from `mounts/`, and remove the directory.
