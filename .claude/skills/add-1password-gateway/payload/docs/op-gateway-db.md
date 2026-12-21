# 1Password gateway: central-DB tables

Tables added by the `module:op-gateway:*` migrations (`src/modules/op-gateway/db/migrations.ts`). Section numbers follow `docs/db-central.md` as of the install.

### 1.19 `op_gateway_attachments`

One row per agent group attached to an op-gateway instance (a group has 0 or 1). The bearer plaintext lives only in OneCLI; this holds its SHA-256 and the OneCLI secret id so detach can remove it.

```sql
CREATE TABLE op_gateway_attachments (
  agent_group_id   TEXT PRIMARY KEY REFERENCES agent_groups(id) ON DELETE CASCADE,
  instance_name    TEXT NOT NULL,
  bearer_sha256    TEXT NOT NULL,
  onecli_secret_id TEXT NOT NULL,
  created_at       TEXT NOT NULL
);
```

- Access layer: `src/modules/op-gateway/store.ts`
- **Readers/writers:** `src/cli/resources/op-gateway.ts` (`ncl op-gateway attach` / `detach`); `src/modules/op-gateway/policy.ts` renders it into op-gateway's `policy.json`.

### 1.20 `secret_grants`

One row per 1Password item granted to an agent group through its op-gateway instance. `ref` is what the operator typed (UUIDs or names); the UUID and name columns hold what op-gateway resolved it to. `state` mirrors op-gateway's `status.json`: `pending | active | name_changed | needs_regrant | not_found | ambiguous`. Every row except `not_found` and `ambiguous` is rendered into the policy (`needs_regrant` stays so op-gateway can answer "re-grant needed"). `field` is set for a field-level grant. `last_event_notified` is the drift event (`name_changed:<vault>/<item>` or `needs_regrant:<item uuid>`) last sent to the operator, so each is sent once.

```sql
CREATE TABLE secret_grants (
  id                  TEXT PRIMARY KEY,
  agent_group_id      TEXT NOT NULL REFERENCES agent_groups(id) ON DELETE CASCADE,
  instance_name       TEXT NOT NULL,
  ref                 TEXT NOT NULL,
  vault_uuid          TEXT,
  item_uuid           TEXT,
  field               TEXT,
  vault_name          TEXT,
  item_title          TEXT,
  state               TEXT NOT NULL,
  created_at          TEXT NOT NULL,
  created_by          TEXT NOT NULL,
  resolved_at         TEXT,
  last_event_notified TEXT
);
```

- Access layer: `src/modules/op-gateway/store.ts`
- **Readers/writers:** `src/cli/resources/op-gateway.ts` (`ncl op-gateway grant` / `revoke` / `list`; `detach` removes the group's rows; `ncl groups delete` removes them by cascade); resolution and drift are read from op-gateway's `status.json` by `src/modules/op-gateway/status.ts` and applied by `src/modules/op-gateway/sync.ts` (from `list`, `grant` and the module sweep in `src/modules/op-gateway/sweep.ts`).

### 1.21 `op_gateway_instance_events`

One row per op-gateway instance that has had an instance-level event (a policy load failure) sent to an operator, so each is sent once, across host restarts. Cleared when the instance loads its policy again.

```sql
CREATE TABLE op_gateway_instance_events (
  instance_name       TEXT PRIMARY KEY,
  last_event_notified TEXT
);
```

- Access layer: `src/modules/op-gateway/store.ts`
- **Readers/writers:** `src/modules/op-gateway/sync.ts` (the module sweep, every 10 s).

### 1.22 `op_gateway_connect_tokens`

One row per op-gateway instance whose 1Password Connect token was recorded with `ncl op-gateway record-token`: its expiry, when to remind an operator (10 days before), and when that reminder went out. Recording again replaces the row and clears `reminded_at`. `remove-instance` deletes the row.

```sql
CREATE TABLE op_gateway_connect_tokens (
  instance_name TEXT PRIMARY KEY,
  recorded_at   TEXT NOT NULL,
  expires_at    TEXT NOT NULL,
  remind_at     TEXT NOT NULL,
  reminded_at   TEXT
);
```

- Access layer: `src/modules/op-gateway/store.ts`
- **Readers/writers:** `src/cli/resources/op-gateway.ts` (`record-token`, `remove-instance`); `src/modules/op-gateway/sync.ts` (module sweep: sends due reminders, sets `reminded_at`).

### 1.23 `op_gateway_released`

One row per OneCLI bearer secret whose agent group was deleted while attached. The trigger `op_gateway_group_deleted` (BEFORE DELETE ON `agent_groups`) copies the attachment here before the cascade removes it; the module sweep then re-renders the instance policy, deletes the secret (setting `secret_deleted_at`), and deletes the row. `notified_at` marks the one operator notice sent if a step fails.

```sql
CREATE TABLE op_gateway_released (
  onecli_secret_id  TEXT PRIMARY KEY,
  agent_group_id    TEXT NOT NULL,
  instance_name     TEXT NOT NULL,
  released_at       TEXT NOT NULL,
  secret_deleted_at TEXT,
  notified_at       TEXT
);
```

- Access layer: `src/modules/op-gateway/store.ts`
- **Readers/writers:** the trigger (insert); `src/modules/op-gateway/released.ts` (module sweep).
