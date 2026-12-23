/**
 * Central-DB rows for op-gateway wiring: one attachment per agent group (which
 * instance serves it, the sha256 of its bearer, the OneCLI secret holding the
 * bearer) and the group's grants.
 */
import { getDb } from '../../db/connection.js';

export interface Attachment {
  agent_group_id: string;
  instance_name: string;
  bearer_sha256: string;
  onecli_secret_id: string;
  created_at: string;
}

export async function getAttachment(agentGroupId: string): Promise<Attachment | undefined> {
  return getDb().get<Attachment>('SELECT * FROM op_gateway_attachments WHERE agent_group_id = ?', agentGroupId);
}

export async function listAttachments(instanceName: string): Promise<Attachment[]> {
  return getDb().all<Attachment>(
    'SELECT * FROM op_gateway_attachments WHERE instance_name = ? ORDER BY agent_group_id',
    instanceName,
  );
}

export async function insertAttachment(a: Attachment): Promise<void> {
  await getDb().run(
    `INSERT INTO op_gateway_attachments (agent_group_id, instance_name, bearer_sha256, onecli_secret_id, created_at)
       VALUES (?, ?, ?, ?, ?)`,
    a.agent_group_id,
    a.instance_name,
    a.bearer_sha256,
    a.onecli_secret_id,
    a.created_at,
  );
}

export async function deleteAttachment(agentGroupId: string): Promise<void> {
  await getDb().run('DELETE FROM op_gateway_attachments WHERE agent_group_id = ?', agentGroupId);
}

/**
 * pending: not yet seen by op-gateway. active: resolved and readable.
 * name_changed: readable, but the item was renamed since it was granted.
 * needs_regrant: the pinned item is gone (deleted, or replaced by a new item
 * under the same name); reads fail with "re-grant needed".
 * not_found / ambiguous: a new grant op-gateway could not resolve.
 */
export const GRANT_STATES = ['pending', 'active', 'name_changed', 'needs_regrant', 'not_found', 'ambiguous'] as const;
export type GrantState = (typeof GRANT_STATES)[number];

export interface Grant {
  id: string;
  agent_group_id: string;
  instance_name: string;
  ref: string;
  vault_uuid: string | null;
  item_uuid: string | null;
  field: string | null;
  vault_name: string | null;
  item_title: string | null;
  state: GrantState;
  created_at: string;
  created_by: string;
  resolved_at: string | null;
  last_event_notified: string | null;
}

/**
 * A grant that stays in the policy. needs_regrant does too, so op-gateway can
 * tell the agent "re-grant needed" rather than "not granted".
 */
export const isLive = (g: Pick<Grant, 'state'>): boolean => g.state !== 'not_found' && g.state !== 'ambiguous';

/** States in which op-gateway has pinned the grant to an item, and so reports its UUIDs. */
export const isPinned = (state: GrantState): boolean =>
  state === 'active' || state === 'name_changed' || state === 'needs_regrant';

export async function getGrant(id: string): Promise<Grant | undefined> {
  return getDb().get<Grant>('SELECT * FROM secret_grants WHERE id = ?', id);
}

export async function listGroupGrants(agentGroupId: string): Promise<Grant[]> {
  return getDb().all<Grant>(
    'SELECT * FROM secret_grants WHERE agent_group_id = ? ORDER BY created_at, id',
    agentGroupId,
  );
}

export async function listInstanceGrants(instanceName: string): Promise<Grant[]> {
  return getDb().all<Grant>(
    'SELECT * FROM secret_grants WHERE instance_name = ? ORDER BY agent_group_id, created_at, id',
    instanceName,
  );
}

/** Every grant on the install, for the operator's cross-group `list --all`. */
export async function listAllGrants(): Promise<Grant[]> {
  return getDb().all<Grant>('SELECT * FROM secret_grants ORDER BY agent_group_id, created_at, id');
}

/** Every attachment on the install, for the operator's cross-group `list --all`. */
export async function listAllAttachments(): Promise<Attachment[]> {
  return getDb().all<Attachment>('SELECT * FROM op_gateway_attachments ORDER BY agent_group_id');
}

export async function insertGrant(g: Grant): Promise<void> {
  await getDb().run(
    `INSERT INTO secret_grants (id, agent_group_id, instance_name, ref, vault_uuid, item_uuid, field, vault_name,
       item_title, state, created_at, created_by, resolved_at, last_event_notified)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    g.id,
    g.agent_group_id,
    g.instance_name,
    g.ref,
    g.vault_uuid,
    g.item_uuid,
    g.field,
    g.vault_name,
    g.item_title,
    g.state,
    g.created_at,
    g.created_by,
    g.resolved_at,
    g.last_event_notified,
  );
}

/** Records what op-gateway resolved a grant to. */
export type GrantResolution = Pick<Grant, 'state' | 'vault_uuid' | 'item_uuid' | 'vault_name' | 'item_title'>;

export async function updateGrantResolution(
  id: string,
  r: GrantResolution & Pick<Grant, 'resolved_at'>,
): Promise<void> {
  await getDb().run(
    `UPDATE secret_grants SET state = ?, vault_uuid = ?, item_uuid = ?, vault_name = ?, item_title = ?, resolved_at = ?
       WHERE id = ?`,
    r.state,
    r.vault_uuid,
    r.item_uuid,
    r.vault_name,
    r.item_title,
    r.resolved_at,
    id,
  );
}

/** Records drift op-gateway reported on a resolved grant, and the event last notified for it. */
export async function updateGrantDrift(id: string, state: GrantState, lastEventNotified: string | null): Promise<void> {
  await getDb().run(
    'UPDATE secret_grants SET state = ?, last_event_notified = ? WHERE id = ?',
    state,
    lastEventNotified,
    id,
  );
}

/** The instance-level event (a policy load failure) last notified, if any. */
export async function getInstanceEvent(instanceName: string): Promise<string | null> {
  const row = await getDb().get<{ last_event_notified: string | null }>(
    'SELECT last_event_notified FROM op_gateway_instance_events WHERE instance_name = ?',
    instanceName,
  );
  return row?.last_event_notified ?? null;
}

export async function setInstanceEvent(instanceName: string, event: string | null): Promise<void> {
  await getDb().run(
    `INSERT INTO op_gateway_instance_events (instance_name, last_event_notified) VALUES (?, ?)
       ON CONFLICT (instance_name) DO UPDATE SET last_event_notified = excluded.last_event_notified`,
    instanceName,
    event,
  );
}

export async function deleteGrant(id: string): Promise<void> {
  await getDb().run('DELETE FROM secret_grants WHERE id = ?', id);
}

export async function deleteGroupGrants(agentGroupId: string): Promise<void> {
  await getDb().run('DELETE FROM secret_grants WHERE agent_group_id = ?', agentGroupId);
}

/** Points a group's attachment at a new bearer and the OneCLI secret holding it. */
export async function updateAttachmentBearer(
  agentGroupId: string,
  bearerSha256: string,
  oneCliSecretId: string,
): Promise<void> {
  await getDb().run(
    'UPDATE op_gateway_attachments SET bearer_sha256 = ?, onecli_secret_id = ? WHERE agent_group_id = ?',
    bearerSha256,
    oneCliSecretId,
    agentGroupId,
  );
}

/** When an instance's 1Password Connect token expires, and the reminder about it. */
export interface ConnectToken {
  instance_name: string;
  recorded_at: string;
  expires_at: string;
  remind_at: string;
  reminded_at: string | null;
}

/** Records (or re-records) an instance's Connect token; re-arms its reminder. */
export async function setConnectToken(t: Omit<ConnectToken, 'reminded_at'>): Promise<void> {
  await getDb().run(
    `INSERT INTO op_gateway_connect_tokens (instance_name, recorded_at, expires_at, remind_at, reminded_at)
       VALUES (?, ?, ?, ?, NULL)
       ON CONFLICT (instance_name) DO UPDATE SET recorded_at = excluded.recorded_at,
         expires_at = excluded.expires_at, remind_at = excluded.remind_at, reminded_at = NULL`,
    t.instance_name,
    t.recorded_at,
    t.expires_at,
    t.remind_at,
  );
}

/** Tokens whose reminder is due at `now` and has not been sent. */
export async function listDueConnectTokens(now: string): Promise<ConnectToken[]> {
  return getDb().all<ConnectToken>(
    'SELECT * FROM op_gateway_connect_tokens WHERE reminded_at IS NULL AND remind_at <= ? ORDER BY instance_name',
    now,
  );
}

export async function markConnectTokenReminded(instanceName: string, at: string): Promise<void> {
  await getDb().run('UPDATE op_gateway_connect_tokens SET reminded_at = ? WHERE instance_name = ?', at, instanceName);
}

export async function deleteConnectToken(instanceName: string): Promise<void> {
  await getDb().run('DELETE FROM op_gateway_connect_tokens WHERE instance_name = ?', instanceName);
}

/** A deleted group's leftovers outside the DB; see op_gateway_released in ./db/migrations.ts. */
export interface Released {
  onecli_secret_id: string;
  agent_group_id: string;
  instance_name: string;
  released_at: string;
  secret_deleted_at: string | null;
  notified_at: string | null;
}

export async function listReleased(): Promise<Released[]> {
  return getDb().all<Released>('SELECT * FROM op_gateway_released ORDER BY released_at, onecli_secret_id');
}

export async function markReleasedSecretDeleted(secretId: string, at: string): Promise<void> {
  await getDb().run('UPDATE op_gateway_released SET secret_deleted_at = ? WHERE onecli_secret_id = ?', at, secretId);
}

export async function markReleasedNotified(secretId: string, at: string): Promise<void> {
  await getDb().run('UPDATE op_gateway_released SET notified_at = ? WHERE onecli_secret_id = ?', at, secretId);
}

export async function deleteReleased(secretId: string): Promise<void> {
  await getDb().run('DELETE FROM op_gateway_released WHERE onecli_secret_id = ?', secretId);
}
