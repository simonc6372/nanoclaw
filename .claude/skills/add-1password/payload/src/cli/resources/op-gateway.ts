/**
 * `ncl op-gateway` — wires an agent group to an op-gateway instance so it can read
 * the 1Password items it has been granted, and nothing else.
 *
 * attach mints a per-group bearer, stores it in OneCLI for the instance's
 * hostname (attached to this group only), mounts the agent-side `op` shim, adds
 * the agent instructions block to the group's instructions.prepend.md and
 * renders the instance policy with the bearer's sha256. detach reverses that,
 * removing the policy entry first so access ends before any cleanup can fail.
 *
 * grant / revoke add and remove single 1Password items, or one field of an
 * item (`op://<vault>/<item>[/<field>]`, by UUID or by name). A grant is
 * written to the policy as pending; op-gateway resolves it and reports the
 * outcome in status.json, which grant waits for (up to OP_GATEWAY_STATUS_WAIT_MS)
 * and list and the module sweep pick up later, along with drift (an item
 * renamed, or deleted and recreated).
 *
 * rotate-bearer replaces a group's bearer in place; remove-instance
 * unregisters an instance no group uses; record-token records when an
 * instance's Connect token expires, for the sweep's reminder.
 *
 * An instance serves the vaults its Connect token can read, as op-gateway
 * reports them. vaults shows them; add-vault and remove-vault change them by
 * minting a replacement token (op-gateway/scripts/set-vaults.sh) and wait for
 * the gateway to report the new set.
 */
import crypto from 'crypto';

import { TIMEZONE } from '../../config.js';
import type { AdditionalMountConfig } from '../../container-config.js';
import type { OpGatewayInstance } from '../../modules/op-gateway/instances.js';
import { getAgentGroup } from '../../db/agent-groups.js';
import { getContainerConfig, updateContainerConfigJson } from '../../db/container-configs.js';
import { findInstance, getInstance, loadInstances, removeInstance } from '../../modules/op-gateway/instances.js';
import { installInstructions, removeInstructions } from '../../modules/op-gateway/instructions.js';
import { releaseAttachment, unregisteredWarning } from '../../modules/op-gateway/lifecycle.js';
import { oneCliSecrets } from '../../modules/op-gateway/onecli.js';
import { renderPolicy } from '../../modules/op-gateway/policy.js';
import { readStatus, UUID_RE } from '../../modules/op-gateway/status.js';
import {
  checkVaultArg,
  EXIT_NO_OP_SESSION,
  EXIT_RESTART_NEEDED,
  findServedVault,
  runSetVaults,
  servedVaults,
  shellCommand,
  vaultMatches,
  vaultWaitMs,
} from '../../modules/op-gateway/vaults.js';
import { syncInstance } from '../../modules/op-gateway/sync.js';
import {
  deleteAttachment,
  deleteConnectToken,
  deleteGrant,
  deleteGroupGrants,
  getAttachment,
  getGrant,
  insertAttachment,
  insertGrant,
  isLive,
  listAllAttachments,
  listAllGrants,
  listAttachments,
  listGroupGrants,
  setConnectToken,
  setInstanceEvent,
  updateAttachmentBearer,
  type Grant,
  type GrantResolution,
} from '../../modules/op-gateway/store.js';
import { parseZonedToUtc } from '../../timezone.js';
import { registerResource } from '../crud.js';
import type { CallerContext } from '../frame.js';
import { GROUP_SCOPE_RESOURCES } from '../registry.js';

const SHIM_CONTAINER_PATH = 'op-gateway';

function requireGroup(args: Record<string, unknown>): string {
  const group = args.group;
  if (typeof group !== 'string' || !group) throw new Error('--group is required');
  return group;
}

async function readMounts(groupId: string): Promise<AdditionalMountConfig[]> {
  const cfg = await getContainerConfig(groupId);
  if (!cfg) throw new Error(`agent group ${groupId} has no container config`);
  return JSON.parse(cfg.additional_mounts || '[]') as AdditionalMountConfig[];
}

async function setShimMount(groupId: string, shimDir: string | null): Promise<void> {
  const others = (await readMounts(groupId)).filter((m) => m.containerPath !== SHIM_CONTAINER_PATH);
  const next = shimDir
    ? [...others, { hostPath: shimDir, containerPath: SHIM_CONTAINER_PATH, readonly: true }]
    : others;
  await updateContainerConfigJson(groupId, 'additional_mounts', next);
}

async function attach(args: Record<string, unknown>) {
  const groupId = requireGroup(args);
  const instanceName = args.instance;
  if (typeof instanceName !== 'string' || !instanceName) throw new Error('--instance is required');
  const instance = getInstance(instanceName);
  await readMounts(groupId); // the group must exist
  const existing = await getAttachment(groupId);
  if (existing)
    throw new Error(`group ${groupId} is already attached to op-gateway instance ${existing.instance_name}`);

  const onecli = oneCliSecrets();
  const { secretId, bearerSha256 } = await createBearerSecret(instance, `op-gateway-${instance.name}-${groupId}`);
  const created_at = new Date().toISOString();
  let attached = false;
  try {
    await onecli.attachSecret(groupId, secretId);
    attached = true;
    // The primary key also stops a concurrent attach that passed the check above.
    await insertAttachment({
      agent_group_id: groupId,
      instance_name: instance.name,
      bearer_sha256: bearerSha256,
      onecli_secret_id: secretId,
      created_at,
    });
  } catch (caught) {
    // Losing a race reads as the plain refusal, not a constraint error.
    const winner = attached ? await getAttachment(groupId) : undefined;
    const e = winner
      ? new Error(`group ${groupId} is already attached to op-gateway instance ${winner.instance_name}`)
      : (caught as Error);
    if (attached) await onecli.detachSecret(groupId, secretId).catch(() => undefined);
    await onecli.deleteSecret(secretId).catch(() => {
      throw new Error(`${e.message}; also failed to delete OneCLI secret ${secretId}, remove it by hand`);
    });
    throw e;
  }
  await setShimMount(groupId, instance.shimDir);
  await renderPolicy(instance);
  const warnings: string[] = [];
  await installInstructions(groupId).catch((e: Error) => {
    warnings.push(`could not add the op-gateway block to the group's instructions.prepend.md: ${e.message}`);
  });
  return {
    agent_group_id: groupId,
    instance: instance.name,
    hostname: instance.hostname,
    created_at,
    note: `Restart the group (ncl groups restart --id ${groupId}) so its container picks up the op shim at /workspace/extra/${SHIM_CONTAINER_PATH}/op and its op-gateway instructions.`,
    ...(warnings.length ? { warnings } : {}),
  };
}

async function detach(args: Record<string, unknown>) {
  const groupId = requireGroup(args);
  const attachment = await getAttachment(groupId);
  if (!attachment) throw new Error(`group ${groupId} is not attached to an op-gateway instance`);

  // Access ends when releaseAttachment re-renders the policy without the group.
  await deleteAttachment(groupId);
  await deleteGroupGrants(groupId);
  const warnings = await releaseAttachment(attachment);
  await setShimMount(groupId, null);
  await removeInstructions(groupId).catch((e: Error) => {
    warnings.push(`could not remove the op-gateway block from the group's instructions.prepend.md: ${e.message}`);
  });
  return {
    detached: groupId,
    instance: attachment.instance_name,
    note: `Restart the group (ncl groups restart --id ${groupId}) so its container drops the op shim and its op-gateway instructions.`,
    ...(warnings.length ? { warnings } : {}),
  };
}

/** The cross-group options of list; any of them makes it the operator's install-wide view. */
const LIST_FILTERS = ['all', 'vault', 'item', 'instance'] as const;

async function list(args: Record<string, unknown>, ctx: CallerContext) {
  if (LIST_FILTERS.some((k) => args[k] !== undefined && args[k] !== false)) return listAll(args, ctx);
  const groupId = requireGroup(args);
  const a = await getAttachment(groupId);
  const instance = a ? findInstance(a.instance_name) : undefined;
  const status = instance ? readStatus(instance) : undefined;
  if (instance) await syncInstance(instance, status);
  return {
    grants: (await listGroupGrants(groupId)).map((g) => grantView(g, status?.grants.get(g.id))),
    attachment: a
      ? {
          agent_group_id: a.agent_group_id,
          instance: a.instance_name,
          hostname: instance?.hostname ?? null,
          created_at: a.created_at,
        }
      : null,
  };
}

function optString(args: Record<string, unknown>, key: string): string | undefined {
  const v = args[key];
  if (v === undefined) return undefined;
  if (typeof v !== 'string' || !v) throw new Error(`--${key} needs a value`);
  return v;
}

/** A vault or item as a grant names it: its UUID, the names it was granted under, its current names. */
function names(uuid: string | null, granted: string | null, renamed: string | undefined, typed: string): string[] {
  return [uuid, granted, renamed, typed].filter((s): s is string => !!s);
}

/**
 * Every live grant on the install, across groups, narrowed by --vault, --item
 * and --instance. Operator-only: it shows which items other groups hold.
 * Matches on UUIDs, the names a grant was resolved to, the current names of a
 * renamed item, and the reference as typed, so a pending grant by name still
 * matches. `--item op://<vault>/<item>/<field>` also matches whole-item grants,
 * which cover that field.
 */
async function listAll(args: Record<string, unknown>, ctx: CallerContext) {
  if (ctx.caller !== 'host') {
    throw new Error('list --all, --vault, --item and --instance show every group, so they are operator-only');
  }
  if (args.group !== undefined) throw new Error('--group cannot be combined with --all, --vault, --item or --instance');
  const instanceName = optString(args, 'instance');
  const vault = optString(args, 'vault');
  const itemArg = optString(args, 'item');
  const item = itemArg?.startsWith('op://')
    ? parseGrantRef(itemArg)
    : itemArg
      ? { vault: null, item: itemArg, field: null }
      : undefined;
  if (instanceName) getInstance(instanceName);

  const instances = loadInstances().filter((i) => !instanceName || i.name === instanceName);
  const statuses = new Map(instances.map((i) => [i.name, readStatus(i)] as const));
  for (const i of instances) await syncInstance(i, statuses.get(i.name));

  const groupNames = new Map<string, string | null>();
  const groupName = async (id: string) => {
    if (!groupNames.has(id)) groupNames.set(id, (await getAgentGroup(id))?.name ?? null);
    return groupNames.get(id)!;
  };

  const grants = [];
  for (const g of await listAllGrants()) {
    if (!isLive(g) || (instanceName && g.instance_name !== instanceName)) continue;
    const view = grantView(g, statuses.get(g.instance_name)?.grants.get(g.id));
    const typed = parseGrantRef(g.ref);
    const vaults = names(g.vault_uuid, g.vault_name, view.renamed_to?.vault_name ?? undefined, typed.vault);
    const items = names(g.item_uuid, g.item_title, view.renamed_to?.item_title ?? undefined, typed.item);
    if (vault && !vaults.includes(vault)) continue;
    if (item) {
      if (item.vault && !vaults.includes(item.vault)) continue;
      if (!items.includes(item.item)) continue;
      if (item.field && g.field !== null && g.field !== item.field) continue;
    }
    grants.push({ agent_group_id: g.agent_group_id, agent_group_name: await groupName(g.agent_group_id), ...view });
  }

  const attachments = [];
  for (const a of await listAllAttachments()) {
    if (instanceName && a.instance_name !== instanceName) continue;
    attachments.push({
      agent_group_id: a.agent_group_id,
      agent_group_name: await groupName(a.agent_group_id),
      instance: a.instance_name,
      hostname: findInstance(a.instance_name)?.hostname ?? null,
      created_at: a.created_at,
    });
  }
  return { grants, attachments };
}

/**
 * Mints a fresh bearer and stores it in OneCLI for the instance's hostname.
 * The bearer itself never leaves this function: callers get the OneCLI
 * secret id and the sha256 that goes into the policy.
 */
async function createBearerSecret(
  instance: OpGatewayInstance,
  name: string,
): Promise<{ secretId: string; bearerSha256: string }> {
  const bearer = crypto.randomBytes(32).toString('hex');
  const secretId = await oneCliSecrets().createSecret({
    name,
    value: bearer,
    hostPattern: instance.hostname,
    headerName: 'Authorization',
    valueFormat: 'Bearer {value}',
  });
  return { secretId, bearerSha256: crypto.createHash('sha256').update(bearer).digest('hex') };
}

/**
 * Replaces a group's bearer without restarting its container: OneCLI injects
 * the credential per request, so the next read carries the new one.
 *
 * Order: create the new secret (a failure here changes nothing); switch the
 * policy to its hash, which kills the old bearer; detach the old secret and
 * attach the new one (OneCLI holds one bearer per agent per host); delete
 * the old secret. Reads fail for the moment between the policy switch and
 * the new attach.
 */
async function rotateBearer(args: Record<string, unknown>) {
  const groupId = requireGroup(args);
  const a = await getAttachment(groupId);
  if (!a) throw new Error(`group ${groupId} is not attached to an op-gateway instance`);
  const instance = getInstance(a.instance_name);
  const onecli = oneCliSecrets();
  const stamp = new Date().toISOString().replace(/[-:]/g, '').slice(0, 15);
  const { secretId, bearerSha256 } = await createBearerSecret(
    instance,
    `op-gateway-${instance.name}-${groupId}-${stamp}`,
  );

  // The old bearer is dead once the policy is rewritten.
  await updateAttachmentBearer(groupId, bearerSha256, secretId);
  try {
    await renderPolicy(instance);
  } catch (e) {
    // op-gateway still holds the old bearer: put the row back and drop the unused new secret.
    await updateAttachmentBearer(groupId, a.bearer_sha256, a.onecli_secret_id);
    const leftover = await onecli.deleteSecret(secretId).then(
      () => '',
      () => `; also delete the unused OneCLI secret ${secretId} by hand`,
    );
    throw new Error(
      `could not rewrite op-gateway instance ${instance.name}'s policy, so ${groupId} keeps its old bearer${leftover}: ${(e as Error).message}`,
      { cause: e },
    );
  }

  const warnings: string[] = [];
  const old = a.onecli_secret_id;
  await onecli.detachSecret(groupId, old).catch((e: Error) => {
    warnings.push(`could not detach old OneCLI secret ${old} from ${groupId}: ${e.message}`);
  });
  const attachError = await onecli.attachSecret(groupId, secretId).then(
    () => null,
    (e: Error) => e,
  );
  await onecli.deleteSecret(old).catch((e: Error) => {
    warnings.push(`could not delete old OneCLI secret ${old}; remove it by hand: ${e.message}`);
  });
  if (attachError) {
    throw new Error(
      `op-gateway now expects the new bearer, but attaching OneCLI secret ${secretId} to ${groupId} failed, ` +
        `so ${groupId} cannot read until it is attached; run rotate-bearer again: ${attachError.message}` +
        (warnings.length ? `; also: ${warnings.join('; ')}` : ''),
    );
  }
  return {
    rotated: groupId,
    instance: instance.name,
    note: 'No restart needed: OneCLI injects the new bearer on the next request.',
    ...(warnings.length ? { warnings } : {}),
  };
}

function requireInstanceName(args: Record<string, unknown>): string {
  const name = args.instance ?? args.id;
  if (typeof name !== 'string' || !name) throw new Error('--instance is required');
  return name;
}

/** Unregisters an instance from the registry file; refused while any group is attached to it. */
async function removeInstanceCmd(args: Record<string, unknown>) {
  const name = requireInstanceName(args);
  getInstance(name);
  const attached = (await listAttachments(name)).map((a) => a.agent_group_id);
  if (attached.length) {
    throw new Error(
      `op-gateway instance ${name} still serves ${attached.join(', ')}; ` +
        `detach them first (ncl op-gateway detach --group <group-id>)`,
    );
  }
  removeInstance(name);
  await deleteConnectToken(name);
  await setInstanceEvent(name, null);
  return {
    removed: name,
    note:
      `Unregistered only. Finish the teardown yourself (op-gateway/RUNBOOK.md, section 4): ` +
      `op-gateway/scripts/gateway-up.sh ${name} down, then delete the op-gateway-${name} agent and ` +
      `op-connect-token-${name} secret in OneCLI. op-connect is shared and stays up.`,
  };
}

const DAY_MS = 24 * 60 * 60 * 1000;
/** The spec issues each instance a 90-day Connect token; --expires overrides it. */
const DEFAULT_TOKEN_DAYS = 90;
const REMIND_DAYS_BEFORE = 10;

/** Records when an instance's Connect token expires, and (re)arms the operator reminder. */
async function recordToken(args: Record<string, unknown>) {
  const name = requireInstanceName(args);
  getInstance(name);
  const now = Date.now();
  let expires = now + DEFAULT_TOKEN_DAYS * DAY_MS;
  if (args.expires !== undefined) {
    // A bare date is midnight in the install timezone, as dates are elsewhere in ncl.
    const parsed =
      typeof args.expires === 'string'
        ? parseZonedToUtc(
            /^\d{4}-\d{2}-\d{2}$/.test(args.expires) ? `${args.expires}T00:00:00` : args.expires,
            TIMEZONE,
          ).getTime()
        : NaN;
    if (!Number.isFinite(parsed)) {
      throw new Error(`--expires must be a date such as 2027-03-15 or 2027-03-15T00:00:00Z`);
    }
    expires = parsed;
  }
  const row = {
    instance_name: name,
    recorded_at: new Date(now).toISOString(),
    expires_at: new Date(expires).toISOString(),
    remind_at: new Date(expires - REMIND_DAYS_BEFORE * DAY_MS).toISOString(),
  };
  await setConnectToken(row);
  return { instance: name, expires_at: row.expires_at, remind_at: row.remind_at };
}

/** The vault argument of add-vault / remove-vault: `--vault`, or the positional. */
function vaultArg(args: Record<string, unknown>): string {
  return checkVaultArg(args.vault ?? args.id);
}

function instanceArg(args: Record<string, unknown>): OpGatewayInstance {
  const name = args.instance;
  if (typeof name !== 'string' || !name) throw new Error('--instance is required');
  return getInstance(name);
}

/** The vaults an instance serves: what its Connect token can read, as op-gateway reports them. */
async function vaults(args: Record<string, unknown>) {
  const instances = args.instance === undefined ? loadInstances() : [instanceArg(args)];
  return {
    instances: instances.map((i) => {
      const served = servedVaults(i);
      return {
        instance: i.name,
        source: served.source,
        vaults: served.vaults,
        ...(served.source === 'registry'
          ? { note: "op-gateway has not reported its vaults; this is the registry's older hand-kept list." }
          : {}),
        ...(served.source === 'none' ? { note: 'op-gateway has not reported its vaults yet; is it running?' } : {}),
      };
    }),
  };
}

/** Live grants on `instance` that name a vault matching any of `typed`. */
async function grantsOnVault(instance: OpGatewayInstance, typed: string[]): Promise<Grant[]> {
  const status = readStatus(instance);
  const held: Grant[] = [];
  for (const g of await listAllGrants()) {
    if (!isLive(g) || g.instance_name !== instance.name) continue;
    const view = grantView(g, status.grants.get(g.id));
    const vaultNames = names(
      g.vault_uuid,
      g.vault_name,
      view.renamed_to?.vault_name ?? undefined,
      parseGrantRef(g.ref).vault,
    );
    if (vaultNames.some((n) => typed.includes(n))) held.push(g);
  }
  return held;
}

async function changeVaults(action: 'add' | 'remove', args: Record<string, unknown>) {
  const instance = instanceArg(args);
  const vault = vaultArg(args);
  const server = optString(args, 'server');
  const before = servedVaults(instance);
  const known = findServedVault(before, vault);

  if (action === 'add' && known && before.source === 'token') {
    return {
      instance: instance.name,
      changed: false,
      vault: known,
      note: `${instance.name} already serves ${known.name || known.id}`,
    };
  }
  if (action === 'remove') {
    if (before.source === 'token') {
      if (!known) throw new Error(`op-gateway instance ${instance.name} does not serve vault ${vault}`);
      if (before.vaults.length === 1) {
        throw new Error(
          `${known.name || known.id} is the only vault op-gateway instance ${instance.name} serves; ` +
            `removing it would leave a token that reads nothing (to retire the instance: ncl op-gateway remove-instance)`,
        );
      }
    }
    const held = await grantsOnVault(instance, [vault, ...(known ? [known.id, known.name].filter(Boolean) : [])]);
    if (held.length) {
      throw new Error(
        `${held.length} grant(s) on vault ${vault} are still held (${held.map((g) => `${g.id} for ${g.agent_group_id}`).join(', ')}); ` +
          `revoke them first (ncl op-gateway revoke <id> --group <group-id>), then remove the vault`,
      );
    }
  }

  const run = { instance: instance.name, action, vault, ...(server ? { server } : {}) };
  const result = await runSetVaults(run);
  if (result.code === EXIT_NO_OP_SESSION) {
    throw new Error(
      `nothing was changed: 1Password's op is not signed in for the NanoClaw host, and minting the token needs it. ` +
        `From a shell where you are signed in (eval $(op signin --account <account>)), run: ${shellCommand(run)}`,
    );
  }
  if (result.code === EXIT_RESTART_NEEDED) {
    // Waiting would only time out: the gateway reads with its old agent until recreated.
    return {
      instance: instance.name,
      changed: true,
      action,
      restart_needed: true,
      vaults: servedVaults(instance).vaults,
      log: result.output.split('\n').slice(-12),
      note:
        `The token was replaced, but the running gateway still uses its earlier OneCLI agent, so the change is not in effect yet` +
        (action === 'remove' ? ` and vault ${vault} is still readable` : '') +
        `. Run on the host: op-gateway/scripts/gateway-up.sh ${instance.name}, then remove the old agent as the log says.`,
    };
  }
  if (result.code !== 0) {
    throw new Error(`set-vaults.sh failed (exit ${result.code}):\n${result.output.split('\n').slice(-15).join('\n')}`);
  }

  // The token changed at once; wait for the gateway to report it.
  const deadline = Date.now() + vaultWaitMs();
  const reflected = () => {
    const s = servedVaults(instance);
    if (s.source !== 'token') return false;
    const hit = s.vaults.some((v) => (known ? v.id === known.id : vaultMatches(v, vault)));
    return action === 'add' ? hit : !hit;
  };
  while (!reflected() && Date.now() < deadline) await new Promise((res) => setTimeout(res, 250));
  const after = servedVaults(instance);
  return {
    instance: instance.name,
    changed: true,
    action,
    vaults: after.vaults,
    log: result.output.split('\n').slice(-12),
    ...(reflected()
      ? {}
      : {
          note:
            `The token was replaced, but op-gateway has not reported the new vault list yet. ` +
            `Check ncl op-gateway vaults --instance ${instance.name} shortly; if it never changes, check docker logs op-gateway-${instance.name}.`,
        }),
  };
}

const addVault = (args: Record<string, unknown>) => changeVaults('add', args);
const removeVault = (args: Record<string, unknown>) => changeVaults('remove', args);

const REF_FORM = 'expected op://<vault>/<item>[/<field>]';

/**
 * Splits `op://<vault>/<item>[/[<section>/]<field>]`; vault and item are UUIDs
 * or names. Without a field the grant covers every field of the item.
 */
function parseGrantRef(ref: unknown): { vault: string; item: string; field: string | null } {
  if (typeof ref !== 'string' || !ref) throw new Error(`a reference is required (${REF_FORM})`);
  const body = ref.startsWith('op://') ? ref.slice('op://'.length) : null;
  // eslint-disable-next-line no-control-regex -- rejecting control characters is the point
  if (body === null || ref.length > 1024 || /[\x00-\x1f\x7f]/.test(ref)) {
    throw new Error(`invalid reference ${JSON.stringify(ref)}: ${REF_FORM}`);
  }
  const segs = body.split('/');
  if (segs.length < 2 || segs.length > 4 || segs.some((s) => !s || s === '.' || s === '..' || s.startsWith('-'))) {
    throw new Error(`invalid reference ${JSON.stringify(ref)}: ${REF_FORM}`);
  }
  return { vault: segs[0], item: segs[1], field: segs.length > 2 ? segs.slice(2).join('/') : null };
}

/** A grant as list and grant show it; a renamed item also shows its current names. */
function grantView(g: Grant, reported?: GrantResolution) {
  return {
    id: g.id,
    ref: g.ref,
    instance: g.instance_name,
    state: g.state,
    vault_uuid: g.vault_uuid,
    item_uuid: g.item_uuid,
    field: g.field,
    vault_name: g.vault_name,
    item_title: g.item_title,
    created_at: g.created_at,
    created_by: g.created_by,
    resolved_at: g.resolved_at,
    ...(g.state === 'name_changed' && reported?.state === 'name_changed'
      ? { renamed_to: { vault_name: reported.vault_name, item_title: reported.item_title } }
      : {}),
  };
}

async function requireAttachedInstance(groupId: string): Promise<OpGatewayInstance> {
  const a = await getAttachment(groupId);
  if (!a) throw new Error('group not attached to an op-gateway — run: ncl op-gateway attach --instance <name>');
  return getInstance(a.instance_name);
}

function statusWaitMs(): number {
  const n = Number(process.env.OP_GATEWAY_STATUS_WAIT_MS ?? 5000);
  return Number.isFinite(n) && n >= 0 ? n : 5000;
}

async function waitForResolution(instance: OpGatewayInstance, grantId: string): Promise<void> {
  const deadline = Date.now() + statusWaitMs();
  for (;;) {
    const r = readStatus(instance).grants.get(grantId);
    if ((r && r.state !== 'pending') || Date.now() >= deadline) return;
    await new Promise((res) => setTimeout(res, 100));
  }
}

async function grant(args: Record<string, unknown>, ctx: CallerContext) {
  const groupId = requireGroup(args);
  const ref = (args.ref ?? args.id) as unknown;
  const instance = await requireAttachedInstance(groupId);
  const { vault, item, field } = parseGrantRef(ref);
  const refStr = ref as string;
  const served = servedVaults(instance);
  if (served.source === 'none') {
    throw new Error(
      `op-gateway instance ${instance.name} has not reported which vaults its token can read yet; ` +
        `is it running? (op-gateway/scripts/gateway-up.sh ${instance.name})`,
    );
  }
  if (!findServedVault(served, vault)) {
    // Only the operator is told how to widen the instance; an agent is told what is wrong.
    const fix =
      ctx.caller === 'host'
        ? `; add it with: ncl op-gateway add-vault ${JSON.stringify(vault)} --instance ${instance.name}`
        : '';
    throw new Error(`vault ${vault} is not served by op-gateway instance ${instance.name}${fix}`);
  }
  const byUuid = UUID_RE.test(vault) && UUID_RE.test(item);
  const dup = (await listGroupGrants(groupId)).find(
    (g) =>
      isLive(g) &&
      (g.ref === refStr || (byUuid && g.vault_uuid === vault && g.item_uuid === item && g.field === field)),
  );
  if (dup?.state === 'needs_regrant') {
    throw new Error(`${refStr} needs a re-grant: revoke ${dup.id} first, then grant again`);
  }
  if (dup) throw new Error(`${refStr} is already granted to ${groupId} as ${dup.id} (${dup.state})`);

  const id = `gr-${crypto.randomBytes(8).toString('hex')}`;
  await insertGrant({
    id,
    agent_group_id: groupId,
    instance_name: instance.name,
    ref: refStr,
    vault_uuid: byUuid ? vault : null,
    item_uuid: byUuid ? item : null,
    field,
    vault_name: null,
    item_title: null,
    state: 'pending',
    created_at: new Date().toISOString(),
    created_by: ctx.caller === 'agent' ? `agent:${ctx.agentGroupId}` : 'operator',
    resolved_at: null,
    last_event_notified: null,
  });
  await renderPolicy(instance);
  await waitForResolution(instance, id);
  const holder = (await syncInstance(instance)).get(id);
  if (holder) throw new Error(`${refStr} resolves to an item already granted to ${groupId} as ${holder}`);
  const g = (await getGrant(id))!;
  return {
    grant: grantView(g),
    ...(g.state === 'pending'
      ? { note: `op-gateway has not resolved ${id} yet; check later with ncl op-gateway list --group ${groupId}` }
      : {}),
  };
}

async function revoke(args: Record<string, unknown>) {
  const groupId = requireGroup(args);
  const key = args.ref ?? args.id;
  if (typeof key !== 'string' || !key) throw new Error('a grant id or reference is required');
  const g = (await listGroupGrants(groupId)).find((x) => x.id === key || x.ref === key);
  if (!g) throw new Error(`no grant ${key} for group ${groupId}`);
  await deleteGrant(g.id);
  const instance = findInstance(g.instance_name);
  if (!instance) {
    return {
      revoked: g.id,
      warnings: [unregisteredWarning(g.instance_name)],
    };
  }
  await renderPolicy(instance);
  return { revoked: g.id, ref: g.ref };
}

registerResource({
  name: 'op-gateway',
  plural: 'op-gateway',
  table: 'op_gateway_attachments',
  description:
    'op-gateway wiring: attach an agent group to an op-gateway instance, then grant it individual 1Password items.',
  idColumn: 'agent_group_id',
  scopeField: 'agent_group_id',
  columns: [],
  operations: {},
  customOperations: {
    attach: {
      access: 'approval',
      description:
        'Attach a group to an op-gateway instance: mints its bearer in OneCLI, mounts the op shim, renders the policy. Use --group and --instance.',
      examples: ['ncl op-gateway attach --group <group-id> --instance main'],
      handler: attach,
    },
    detach: {
      access: 'approval',
      description: 'Detach a group from its op-gateway instance and remove all of its grants. Use --group.',
      examples: ['ncl op-gateway detach --group <group-id>'],
      handler: detach,
    },
    grant: {
      access: 'approval',
      description:
        'Grant a group one 1Password item, or one field of it, through its op-gateway: op://<vault>/<item>[/<field>], by UUID or name. Waits for op-gateway to resolve it. Use --group.',
      examples: [
        'ncl op-gateway grant op://team-vault/postgres --group <group-id>',
        'ncl op-gateway grant op://team-vault/postgres/password --group <group-id>',
      ],
      handler: grant,
    },
    revoke: {
      access: 'approval',
      description: 'Revoke a grant by its id or reference. Use --group.',
      examples: ['ncl op-gateway revoke gr-0123456789abcdef --group <group-id>'],
      handler: revoke,
    },
    'rotate-bearer': {
      access: 'approval',
      description:
        "Replace a group's op-gateway bearer: the old one stops working at once and the new one is attached in OneCLI. No restart needed. Use --group.",
      examples: ['ncl op-gateway rotate-bearer --group <group-id>'],
      handler: rotateBearer,
    },
    'remove-instance': {
      access: 'approval',
      hostOnly: true,
      description:
        'Unregister an op-gateway instance from the instance registry. Refused while any group is attached to it. Use --instance.',
      examples: ['ncl op-gateway remove-instance --instance main'],
      handler: removeInstanceCmd,
    },
    'add-vault': {
      access: 'approval',
      hostOnly: true,
      description:
        'Serve another vault from an op-gateway instance: checks the vault exists, lets the Connect server read it, mints a replacement Connect token that covers it, swaps it into OneCLI and deletes the earlier token. Needs a signed-in `op` (otherwise nothing changes and the command to run from your shell is printed). Use --instance; --server <connect server> the first time. Positional or --vault: name or UUID.',
      examples: [
        'ncl op-gateway add-vault team-vault --instance main --server my-connect',
        'ncl op-gateway add-vault --vault team-vault --instance main',
      ],
      handler: addVault,
    },
    'remove-vault': {
      access: 'approval',
      hostOnly: true,
      description:
        "Stop serving a vault from an op-gateway instance: mints a replacement Connect token without it, swaps it into OneCLI and deletes the earlier token, so the vault is out of reach. Refused while any group holds a grant on the vault or if it is the instance's only vault. Same requirements as add-vault.",
      examples: ['ncl op-gateway remove-vault team-vault --instance main'],
      handler: removeVault,
    },
    vaults: {
      access: 'open',
      hostOnly: true,
      description:
        'Show the vaults an op-gateway instance serves: what its Connect token can read, as op-gateway reports them. Without --instance, every instance.',
      examples: ['ncl op-gateway vaults', 'ncl op-gateway vaults --instance main'],
      handler: vaults,
    },
    'record-token': {
      access: 'approval',
      hostOnly: true,
      description:
        "Record when an instance's 1Password Connect token expires (default: 90 days from now); the host reminds an operator 10 days before. Run it whenever the token is issued or replaced. Use --instance [--expires <date>].",
      examples: [
        'ncl op-gateway record-token --instance main',
        'ncl op-gateway record-token --instance main --expires 2027-03-15',
      ],
      handler: recordToken,
    },
    list: {
      access: 'open',
      description:
        "Show a group's op-gateway attachment and grants, with each grant's field (if limited to one) and state (name_changed and needs_regrant flag drift in 1Password). Use --group. " +
        "Operator only: --all shows every group's live grants and attachments; --vault <uuid|name>, --item <uuid|name|op://vault/item[/field]> and --instance <name> narrow it to who can read what.",
      examples: [
        'ncl op-gateway list --group <group-id>',
        'ncl op-gateway list --all',
        'ncl op-gateway list --vault team-vault',
        'ncl op-gateway list --item op://team-vault/postgres/password',
      ],
      handler: list,
    },
  },
});

// An agent may use `ncl op-gateway` at cli_scope group: list is open (its own
// group only, and its cross-group options refuse agents); the write verbs are
// approval-gated or operator-only.
GROUP_SCOPE_RESOURCES.add('op-gateway');
