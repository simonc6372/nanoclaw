# Remove the 1Password gateway

Every step is idempotent. Tear down each instance first (`op-gateway/RUNBOOK.md`, section 4,
or `add-1password-gateway-instance/REMOVE.md`), then detach any group still attached
(`ncl op-gateway list --group <id>`), and take op-connect down
(`op-gateway/scripts/connect-up.sh down`).

## 1. Revert the core edits

```bash
git apply --reverse .claude/skills/add-1password-gateway/payload/core.patch
```

## 2. Remove the two import lines

```bash
sed -i "/^import '\.\/op-gateway\/index\.js';$/d" src/modules/index.ts
sed -i "/^import '\.\/op-gateway\.js';$/d" src/cli/resources/index.ts
```

## 3. Remove the copied files

```bash
rm -rf op-gateway src/modules/op-gateway docs/op-gateway-db.md \
  src/cli/resources/op-gateway.ts src/cli/resources/op-gateway.test.ts \
  src/modules/approvals/operator-notice.ts src/modules/approvals/operator-notice.test.ts
```

## 4. Leftover state

The central-DB tables (`op_gateway_attachments`, `secret_grants`, `op_gateway_instance_events`,
`op_gateway_connect_tokens`) stay; they are empty once every group is detached and can be
dropped by hand. `~/.config/nanoclaw/op-gateway-instances.json`, `data/op-gateway-*` and
`data/op-connect` hold no secret after teardown; delete them.

The read-only allowed root this skill added for `mounts/` stays in
`~/.config/nanoclaw/mount-allowlist.json`. It is not removed automatically, because another
skill may have come to rely on it and silently narrowing the allowlist would break those
mounts instead. Drop the entry whose description names op-gateway (or run `/manage-mounts`)
once nothing else mounts from `mounts/`, and remove the directory.
