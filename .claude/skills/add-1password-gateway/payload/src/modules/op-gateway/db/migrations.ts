/**
 * Central-DB tables for the 1Password gateway, registered as module migrations
 * (`module:op-gateway:*`) so they never collide with trunk's numbered migrations.
 *
 * One migration, because the four tables are one unit: an install that predates
 * the op-gate → op-gateway rename carries its rows over by renaming its tables,
 * and a fresh install creates them. Every statement is conditional, so applying
 * this to either shape is safe and re-running it changes nothing.
 */
import { registerMigration } from '../../../db/migrations/index.js';

/** Old name → new name, for an install made before the rename. */
const RENAMES: ReadonlyArray<readonly [string, string]> = [
  ['op_gate_attachments', 'op_gateway_attachments'],
  ['op_gate_instance_events', 'op_gateway_instance_events'],
  ['op_gate_connect_tokens', 'op_gateway_connect_tokens'],
];

registerMigration({
  version: 1,
  name: 'module:op-gateway:tables',
  async up(db) {
    for (const [from, to] of RENAMES) {
      if ((await db.hasTable(from)) && !(await db.hasTable(to))) {
        await db.exec(`ALTER TABLE ${from} RENAME TO ${to};`);
      }
    }

    // One row per agent group attached to an instance (0 or 1). The bearer's
    // plaintext lives only in OneCLI; this holds its SHA-256 and the OneCLI
    // secret id so detach can remove it.
    await db.exec(`
      CREATE TABLE IF NOT EXISTS op_gateway_attachments (
        agent_group_id   TEXT PRIMARY KEY REFERENCES agent_groups(id),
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
        agent_group_id      TEXT NOT NULL REFERENCES agent_groups(id),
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
  },
});
