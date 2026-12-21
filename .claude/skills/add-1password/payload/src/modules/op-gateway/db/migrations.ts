/**
 * Central-DB tables for op-gateway (per-group 1Password item grants), registered as one module
 * migration (`module:op-gateway:tables`) so they never collide with trunk's
 * numbered migrations.
 *
 * Every row keyed on an agent group goes when the group does (ON DELETE
 * CASCADE), so core's `ncl groups delete` needs no help from this module. What
 * a deleted group leaves outside the DB (its policy entry and its OneCLI bearer
 * secret) is recorded by a trigger in op_gateway_released, and the module sweep
 * cleans it up (./released.ts).
 */
import { registerMigration } from '../../../db/migrations/index.js';

registerMigration({
  version: 1,
  name: 'module:op-gateway:tables',
  async up(db) {
    // One row per agent group attached to an instance (0 or 1). The bearer's
    // plaintext lives only in OneCLI; this holds its SHA-256 and the OneCLI
    // secret id so detach can remove it.
    await db.exec(`
      CREATE TABLE IF NOT EXISTS op_gateway_attachments (
        agent_group_id   TEXT PRIMARY KEY REFERENCES agent_groups(id) ON DELETE CASCADE,
        instance_name    TEXT NOT NULL,
        bearer_sha256    TEXT NOT NULL,
        onecli_secret_id TEXT NOT NULL,
        created_at       TEXT NOT NULL
      );
    `);

    // One row per 1Password item granted to a group. `ref` is what the operator
    // typed; the UUID and name columns hold what op-gateway resolved it to.
    // `state` mirrors op-gateway's status.json (GRANT_STATES in ../store.ts).
    await db.exec(`
      CREATE TABLE IF NOT EXISTS secret_grants (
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
      CREATE INDEX IF NOT EXISTS idx_secret_grants_group ON secret_grants (agent_group_id);
      CREATE INDEX IF NOT EXISTS idx_secret_grants_instance ON secret_grants (instance_name);
    `);

    // An instance-level event (a policy load failure) is notified once, across restarts.
    await db.exec(`
      CREATE TABLE IF NOT EXISTS op_gateway_instance_events (
        instance_name       TEXT PRIMARY KEY,
        last_event_notified TEXT
      );
    `);

    // The recorded expiry of each instance's Connect token, and its reminder state.
    await db.exec(`
      CREATE TABLE IF NOT EXISTS op_gateway_connect_tokens (
        instance_name TEXT PRIMARY KEY,
        recorded_at   TEXT NOT NULL,
        expires_at    TEXT NOT NULL,
        remind_at     TEXT NOT NULL,
        reminded_at   TEXT
      );
    `);

    // What a deleted group's attachment left behind: its entry in the instance
    // policy and its OneCLI bearer secret. Filled by the trigger below, emptied
    // by the module sweep once both are gone. No FK: the group no longer exists.
    await db.exec(`
      CREATE TABLE IF NOT EXISTS op_gateway_released (
        onecli_secret_id  TEXT PRIMARY KEY,
        agent_group_id    TEXT NOT NULL,
        instance_name     TEXT NOT NULL,
        released_at       TEXT NOT NULL,
        secret_deleted_at TEXT,
        notified_at       TEXT
      );
    `);

    // BEFORE, so the attachment row is still there to copy; the cascade then removes it.
    await db.exec(`
      CREATE TRIGGER IF NOT EXISTS op_gateway_group_deleted
      BEFORE DELETE ON agent_groups
      BEGIN
        INSERT OR IGNORE INTO op_gateway_released (onecli_secret_id, agent_group_id, instance_name, released_at)
          SELECT onecli_secret_id, agent_group_id, instance_name, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
            FROM op_gateway_attachments WHERE agent_group_id = OLD.id;
      END;
    `);
  },
});
