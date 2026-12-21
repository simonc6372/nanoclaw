/**
 * Copies what op-gateway reports in status.json into the central DB, and tells
 * an operator about each new event, once.
 *
 * - Pending grants take op-gateway's verdict. An active one is pinned in the
 *   policy to the UUIDs op-gateway found, so a later rename cannot move it.
 * - Resolved grants follow drift: name_changed (still readable) and
 *   needs_regrant (the pinned item is gone). Their UUIDs and names stay as
 *   granted; op-gateway keeps reporting drift against them.
 * - A failed policy load is reported for the instance.
 * - A Connect token recorded with `ncl op-gateway record-token` is reminded
 *   about once, from 10 days before it expires (recording it again re-arms
 *   the reminder). The notice goes to a global admin or the owner.
 *
 * Each grant remembers the event it was last notified about, and each
 * instance its last load failure, so a repeat sweep, or a host restart, sends
 * nothing new. The event is recorded before the notice is sent: a crash in
 * between loses a notice rather than sending one twice.
 */
import { TIMEZONE } from '../../config.js';
import { log } from '../../log.js';
import { formatLocalTime } from '../../timezone.js';
import { notifyOperator } from '../approvals/operator-notice.js';
import { loadInstances, type OpGatewayInstance } from './instances.js';
import { renderPolicy } from './policy.js';
import { readStatus, type InstanceStatus } from './status.js';
import {
  deleteGrant,
  getInstanceEvent,
  isLive,
  isPinned,
  listAttachments,
  listDueConnectTokens,
  listInstanceGrants,
  markConnectTokenReminded,
  setInstanceEvent,
  updateGrantDrift,
  updateGrantResolution,
  type ConnectToken,
  type Grant,
  type GrantResolution,
} from './store.js';

/**
 * How to name the item's vault in an operator-facing message.
 *
 * op-gateway reports vault_name only when it resolved the item by name. A grant
 * whose ref names the vault by UUID comes back with vault_name null, which used
 * to reach the operator verbatim as "renamed to null/<title>". Fall back to what
 * the grant itself knows, then to the vault in its ref.
 */
function vaultLabel(g: Grant, r: GrantResolution): string {
  return r.vault_name ?? g.vault_name ?? g.ref.replace(/^op:\/\//, '').split('/')[0] ?? 'unknown vault';
}

function driftEvent(g: Grant, r: GrantResolution): string | null {
  if (r.state === 'name_changed') return `name_changed:${vaultLabel(g, r)}/${r.item_title}`;
  if (r.state === 'needs_regrant') return `needs_regrant:${g.item_uuid}`;
  return null;
}

function driftNotice(g: Grant, r: GrantResolution): string {
  const which = `${g.ref} (${g.id}) granted to ${g.agent_group_id}`;
  return r.state === 'name_changed'
    ? `op-gateway: the 1Password item behind ${which} was renamed to ${vaultLabel(g, r)}/${r.item_title}. ` +
        `It is still readable; revoke and grant it again to use the new name.`
    : `op-gateway: the 1Password item behind ${which} was deleted or replaced. ` +
        `Reads now fail with "re-grant needed": revoke ${g.id} and grant it again.`;
}

/** Resolves a pending grant; returns the id of a grant that already covers its item, if any. */
async function resolvePending(
  g: Grant,
  r: GrantResolution,
  all: Grant[],
  dropped: Set<string>,
): Promise<string | null> {
  // A pinned item that is already gone was never readable: plainly not found.
  const state = r.state === 'needs_regrant' ? 'not_found' : r.state;
  const holder =
    state === 'active' &&
    all.find(
      (o) =>
        o.id !== g.id &&
        o.agent_group_id === g.agent_group_id &&
        !dropped.has(o.id) &&
        isLive(o) &&
        o.vault_uuid === r.vault_uuid &&
        o.item_uuid === r.item_uuid &&
        o.field === g.field,
    );
  if (holder) {
    await deleteGrant(g.id);
    return holder.id;
  }
  await updateGrantResolution(g.id, {
    ...r,
    state,
    vault_uuid: r.vault_uuid ?? g.vault_uuid,
    item_uuid: r.item_uuid ?? g.item_uuid,
    resolved_at: new Date().toISOString(),
  });
  return null;
}

async function syncLoad(instance: OpGatewayInstance, status: InstanceStatus): Promise<void> {
  if (!status.load) return;
  const last = await getInstanceEvent(instance.name);
  if (status.load.ok) {
    if (last !== null) await setInstanceEvent(instance.name, null);
    return;
  }
  const event = `load_failed:${status.load.error ?? 'unknown error'}`;
  if (event === last) return;
  await setInstanceEvent(instance.name, event);
  const [first] = await listAttachments(instance.name);
  if (!first) return;
  await notifyOperator(
    first.agent_group_id,
    `op-gateway instance ${instance.name} could not load its policy: ${status.load.error ?? 'unknown error'}. ` +
      `It keeps serving the last policy it loaded.`,
  );
}

/**
 * Syncs one instance from its status file (or the one given). Returns, for
 * each pending grant dropped because the group already holds its item, the id
 * of the grant that does.
 */
export async function syncInstance(
  instance: OpGatewayInstance,
  status: InstanceStatus = readStatus(instance),
): Promise<Map<string, string>> {
  const dropped = new Map<string, string>();
  const grants = await listInstanceGrants(instance.name);
  let resolved = false;
  for (const g of grants) {
    const r = status.grants.get(g.id);
    // op-gateway briefly reports a grant as pending whenever its policy entry changes.
    if (!r || r.state === 'pending') continue;
    if (g.state === 'pending') {
      resolved = true;
      const holder = await resolvePending(g, r, grants, new Set(dropped.keys()));
      if (holder) dropped.set(g.id, holder);
      continue;
    }
    if (!isLive(g) || !isPinned(r.state)) continue;
    const event = driftEvent(g, r);
    if (r.state === g.state && event === g.last_event_notified) continue;
    await updateGrantDrift(g.id, r.state, event);
    if (event && event !== g.last_event_notified) await notifyOperator(g.agent_group_id, driftNotice(g, r));
  }
  await syncLoad(instance, status);
  if (resolved) await renderPolicy(instance);
  return dropped;
}

const DAY_MS = 24 * 60 * 60 * 1000;

function tokenNotice(t: ConnectToken, now: number): string {
  const expires = Date.parse(t.expires_at);
  const day = formatLocalTime(t.expires_at, TIMEZONE);
  const when =
    expires <= now
      ? `expired on ${day}; op-gateway can no longer read 1Password`
      : `expires on ${day} (in ${Math.ceil((expires - now) / DAY_MS)} days)`;
  return (
    `op-gateway instance ${t.instance_name}: its 1Password Connect token ${when}. ` +
    `Issue a new token for the instance, then run: ncl op-gateway record-token --instance ${t.instance_name} --expires <date>`
  );
}

/** Sends each due Connect token reminder once, for registered instances. */
async function remindConnectTokens(instances: OpGatewayInstance[]): Promise<void> {
  const now = new Date();
  const registered = new Set(instances.map((i) => i.name));
  for (const t of await listDueConnectTokens(now.toISOString())) {
    if (!registered.has(t.instance_name)) continue;
    // Marked before sending, as with the other events: lose a notice rather than repeat it.
    await markConnectTokenReminded(t.instance_name, now.toISOString());
    await notifyOperator(null, tokenNotice(t, now.getTime()));
  }
}

/** Host-sweep duty: syncs every registered instance that has a group attached, then sends due token reminders. */
export async function sweepOpGatewayStatus(): Promise<void> {
  let instances: OpGatewayInstance[];
  /* eslint-disable no-catch-all/no-catch-all -- a broken instance registry or one failing instance must not stop the sweep; each is logged and retried next tick */
  try {
    instances = loadInstances();
  } catch (err) {
    log.error('op-gateway status sweep: cannot read the instance registry', { err });
    return;
  }
  for (const instance of instances) {
    try {
      if ((await listAttachments(instance.name)).length) await syncInstance(instance);
    } catch (err) {
      log.error('op-gateway status sweep failed', { instance: instance.name, err });
    }
  }
  try {
    await remindConnectTokens(instances);
  } catch (err) {
    log.error('op-gateway status sweep: Connect token reminders failed', { err });
  }
  /* eslint-enable no-catch-all/no-catch-all */
}
