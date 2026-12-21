/**
 * The op-gateway status sweep (seam 2): fixture status.json files stand in for
 * op-gateway, a stub delivery adapter records operator notices, and grant states
 * are observed through `ncl op-gateway list`.
 */
import fs from 'fs';
import path from 'path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const TEST_DIR = '/tmp/nanoclaw-test-op-gateway-sweep';

vi.mock('../approvals/index.js', () => ({ registerApprovalHandler: vi.fn(), requestApproval: vi.fn() }));
vi.mock('../../container-runner.js', () => ({
  wakeContainer: vi.fn().mockResolvedValue(undefined),
  isContainerRunning: vi.fn().mockReturnValue(false),
  getActiveContainerCount: vi.fn().mockReturnValue(0),
  killContainer: vi.fn(),
}));
vi.mock('../../config.js', async () => {
  const actual = await vi.importActual('../../config.js');
  return {
    ...actual,
    DATA_DIR: '/tmp/nanoclaw-test-op-gateway-sweep/data',
  };
});

import type { ChannelAdapter } from '../../channels/adapter.js';
import {
  initChannelAdapters,
  registerChannelAdapter,
  teardownChannelAdapters,
} from '../../channels/channel-registry.js';
import { dispatch } from '../../cli/dispatch.js';
import { TIMEZONE } from '../../config.js';
import { formatLocalTime } from '../../timezone.js';
import '../../cli/resources/op-gateway.js';
import './db/migrations.js'; // the module's tables, registered as the barrel would
import { closeDb, createAgentGroup, initTestDb, runMigrations } from '../../db/index.js';
import { setDeliveryAdapter } from '../../delivery.js';
import { grantRole } from '../permissions/db/user-roles.js';
import { createUser } from '../permissions/db/users.js';
import { loadInstances, setInstancesPathForTests } from './instances.js';
import { renderPolicy } from './policy.js';
import { deleteAttachment, insertAttachment, insertGrant, type Grant } from './store.js';
import { sweepOpGatewayStatus } from './sync.js';

setInstancesPathForTests(path.join(TEST_DIR, 'op-gateway-instances.json'));

const now = () => new Date().toISOString();
const GID = 'ag-alpha';
const VAULT_UUID = 'vvvvvvvvvvvvvvvvvvvvvvvvv1';
const ITEM_UUID = 'iiiiiiiiiiiiiiiiiiiiiiiii1';
const REF = 'op://team-vault/postgres';
const dirs = { policy: path.join(TEST_DIR, 'policy'), status: path.join(TEST_DIR, 'state') };

const FIXTURE = JSON.parse(
  fs.readFileSync(path.join(__dirname, '../../../op-gateway/testdata/fixtures/status.json'), 'utf8'),
) as Record<string, unknown> & { grants: Record<string, Record<string, unknown>> };
const ACTIVE = FIXTURE.grants['gr-alpha-db'];

function writeStatus(over: { grants?: Record<string, unknown>; load?: unknown; instance?: string }): void {
  fs.writeFileSync(path.join(dirs.status, 'status.json'), JSON.stringify({ ...FIXTURE, loaded_at: now(), ...over }));
}
const grantStatus = (s: Record<string, unknown>) => writeStatus({ grants: { 'gr-alpha-db': s } });

let notices: string[];

async function grantRow(over: Partial<Grant> = {}): Promise<void> {
  await insertGrant({
    id: 'gr-alpha-db',
    agent_group_id: GID,
    instance_name: 'main',
    ref: REF,
    vault_uuid: VAULT_UUID,
    item_uuid: ITEM_UUID,
    field: null,
    vault_name: 'team-vault',
    item_title: 'postgres',
    state: 'active',
    created_at: now(),
    created_by: 'operator',
    resolved_at: now(),
    last_event_notified: null,
    ...over,
  });
}

async function listed(): Promise<Array<Record<string, unknown>>> {
  const res = await dispatch({ id: 'req', command: 'op-gateway-list', args: { group: GID } }, { caller: 'host' });
  if (!res.ok) throw new Error(res.error.message);
  return (res.data as { grants: Array<Record<string, unknown>> }).grants;
}

const policyGrants = () =>
  JSON.parse(fs.readFileSync(path.join(dirs.policy, 'policy.json'), 'utf8')).groups[GID].grants as Array<
    Record<string, unknown>
  >;

beforeEach(async () => {
  if (fs.existsSync(TEST_DIR)) fs.rmSync(TEST_DIR, { recursive: true });
  for (const d of Object.values(dirs)) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(
    path.join(TEST_DIR, 'op-gateway-instances.json'),
    JSON.stringify({
      instances: [
        {
          name: 'main',
          hostname: 'op-gateway',
          vaults: [VAULT_UUID, 'team-vault'],
          policyDir: dirs.policy,
          statusDir: dirs.status,
          shimDir: path.join(TEST_DIR, 'shim'),
        },
      ],
    }),
  );
  await runMigrations(await initTestDb());
  await createAgentGroup({ id: GID, name: GID, folder: GID, agent_provider: null, created_at: now() });
  await insertAttachment({
    agent_group_id: GID,
    instance_name: 'main',
    bearer_sha256: 'a'.repeat(64),
    onecli_secret_id: 'sec-1',
    created_at: now(),
  });

  notices = [];
  setDeliveryAdapter({
    deliver: async (_type, _platform, _thread, _kind, content) => {
      notices.push((JSON.parse(content) as { text: string }).text);
      return 'msg-1';
    },
  });
  const adapter: ChannelAdapter = {
    name: 'discord',
    channelType: 'discord',
    instance: 'discord',
    supportsThreads: false,
    async setup() {},
    async teardown() {},
    isConnected: () => true,
    async deliver() {
      return undefined;
    },
    async setTyping() {},
    openDM: async (handle: string) => `dm-${handle}`,
  };
  registerChannelAdapter('discord', { factory: () => adapter });
  await initChannelAdapters(() => ({
    conversations: [],
    onInbound: () => {},
    onInboundEvent: () => {},
    onMetadata: () => {},
    onAction: () => {},
  }));
  await createUser({ id: 'discord:owner', kind: 'discord', display_name: null, created_at: now() });
  await grantRole({
    user_id: 'discord:owner',
    role: 'owner',
    agent_group_id: null,
    granted_by: null,
    granted_at: now(),
  });
});

afterEach(async () => {
  await teardownChannelAdapters();
  await closeDb();
  if (fs.existsSync(TEST_DIR)) fs.rmSync(TEST_DIR, { recursive: true });
});

describe('op-gateway status sweep', () => {
  it('a renamed item sends one notice and list flags the grant', async () => {
    await grantRow();
    grantStatus({ ...ACTIVE, state: 'name_changed', item_title: 'postgres-main' });
    await sweepOpGatewayStatus();
    await sweepOpGatewayStatus();

    expect(notices).toHaveLength(1);
    expect(notices[0]).toContain(REF);
    expect(notices[0]).toContain('team-vault/postgres-main');
    expect(notices[0]).toContain(GID);
    expect(await listed()).toEqual([
      expect.objectContaining({
        state: 'name_changed',
        renamed_to: { vault_name: 'team-vault', item_title: 'postgres-main' },
      }),
    ]);
  });

  // From the live acceptance run: a grant whose ref names the vault by UUID
  // comes back from op-gateway with vault_name null, and the operator notice
  // read "renamed to null/<title>".
  it('a rename notice names the vault even when op-gateway reports none', async () => {
    await grantRow({ ref: `op://${VAULT_UUID}/postgres`, vault_name: null });
    grantStatus({ ...ACTIVE, state: 'name_changed', vault_name: null, item_title: 'postgres-main' });
    await sweepOpGatewayStatus();

    expect(notices).toHaveLength(1);
    expect(notices[0]).not.toContain('null/');
    expect(notices[0]).toContain(`${VAULT_UUID}/postgres-main`);
  });

  it('a second rename is a new event; a rename that is undone and redone notifies again', async () => {
    await grantRow();
    grantStatus({ ...ACTIVE, state: 'name_changed', item_title: 'postgres-main' });
    await sweepOpGatewayStatus();
    grantStatus({ ...ACTIVE, state: 'name_changed', item_title: 'postgres-prod' });
    await sweepOpGatewayStatus();
    grantStatus(ACTIVE);
    await sweepOpGatewayStatus();
    expect((await listed())[0]).toMatchObject({ state: 'active' });
    grantStatus({ ...ACTIVE, state: 'name_changed', item_title: 'postgres-prod' });
    await sweepOpGatewayStatus();
    expect(notices).toHaveLength(3);
  });

  it('a deleted and recreated item sends one re-grant notice and list shows needs_regrant', async () => {
    await grantRow();
    grantStatus({ ...ACTIVE, state: 'needs_regrant' });
    await sweepOpGatewayStatus();
    await sweepOpGatewayStatus();

    expect(notices).toHaveLength(1);
    expect(notices[0]).toMatch(/re-grant/);
    expect(notices[0]).toContain('gr-alpha-db');
    expect(await listed()).toEqual([expect.objectContaining({ state: 'needs_regrant', item_uuid: ITEM_UUID })]);
    // Still in the policy: op-gateway is what tells the agent "re-grant needed".
    await renderPolicy(loadInstances()[0]);
    expect(policyGrants().map((g) => g.id)).toEqual(['gr-alpha-db']);
  });

  it('ignores op-gateway briefly reporting a resolved grant as pending', async () => {
    await grantRow();
    grantStatus({ state: 'pending', vault_uuid: '', item_uuid: '' });
    await sweepOpGatewayStatus();
    expect((await listed())[0]).toMatchObject({ state: 'active', item_uuid: ITEM_UUID });
    expect(notices).toEqual([]);
  });

  it('resolves pending grants and pins them in the policy', async () => {
    await grantRow({ state: 'pending', vault_uuid: null, item_uuid: null, vault_name: null, item_title: null });
    grantStatus(ACTIVE);
    await sweepOpGatewayStatus();
    expect((await listed())[0]).toMatchObject({ state: 'active', item_uuid: ITEM_UUID });
    expect(policyGrants()[0]).toMatchObject({ vault_uuid: VAULT_UUID, item_uuid: ITEM_UUID, item_title: 'postgres' });
    expect(notices).toEqual([]);
  });

  it('a pending grant whose pinned item is gone is not_found, without a notice', async () => {
    await grantRow({ state: 'pending', ref: `op://${VAULT_UUID}/${ITEM_UUID}`, vault_name: null, item_title: null });
    grantStatus({ ...ACTIVE, state: 'needs_regrant' });
    await sweepOpGatewayStatus();
    expect((await listed())[0]).toMatchObject({ state: 'not_found' });
    expect(notices).toEqual([]);
  });

  it('a policy load failure sends one notice, and a later failure after recovery sends another', async () => {
    await grantRow();
    const failed = { ok: false, error: 'invalid character } in policy.json' };
    writeStatus({ load: failed });
    await sweepOpGatewayStatus();
    await sweepOpGatewayStatus();
    expect(notices).toHaveLength(1);
    expect(notices[0]).toContain('main');
    expect(notices[0]).toContain('invalid character } in policy.json');

    writeStatus({});
    await sweepOpGatewayStatus();
    writeStatus({ load: failed });
    await sweepOpGatewayStatus();
    expect(notices).toHaveLength(2);
  });

  it('reports a load failure op-gateway wrote before it knew its instance name', async () => {
    await grantRow();
    writeStatus({ instance: '', grants: {}, load: { ok: false, error: 'unsafe permissions on /policy' } });
    await sweepOpGatewayStatus();
    expect(notices).toHaveLength(1);
    expect((await listed())[0]).toMatchObject({ state: 'active' });
  });

  it('skips a missing status file and an unregistered instance without throwing', async () => {
    await grantRow();
    await expect(sweepOpGatewayStatus()).resolves.toBeUndefined();
    fs.writeFileSync(path.join(TEST_DIR, 'op-gateway-instances.json'), '{ nope');
    await expect(sweepOpGatewayStatus()).resolves.toBeUndefined();
    expect(notices).toEqual([]);
  });
});

describe('Connect token expiry reminder', () => {
  const DAY = 24 * 60 * 60 * 1000;
  const iso = (ms: number) => new Date(ms).toISOString();
  const record = async (expires: string) => {
    const res = await dispatch(
      { id: 'req', command: 'op-gateway-record-token', args: { instance: 'main', expires } },
      { caller: 'host' },
    );
    if (!res.ok) throw new Error(res.error.message);
  };

  it('sends one notice once the reminder is due, across repeat sweeps', async () => {
    const expires = iso(Date.now() + 5 * DAY);
    await record(expires);
    await sweepOpGatewayStatus();
    await sweepOpGatewayStatus();
    expect(notices).toHaveLength(1);
    expect(notices[0]).toContain('main');
    expect(notices[0]).toMatch(/Connect token/);
    expect(notices[0]).toContain('op-gateway record-token');
    // Shown in the install timezone, like every other time a user sees.
    expect(notices[0]).toContain(formatLocalTime(expires, TIMEZONE));
  });

  it('sends nothing while the reminder is not yet due', async () => {
    await record(iso(Date.now() + 30 * DAY));
    await sweepOpGatewayStatus();
    expect(notices).toEqual([]);
  });

  it('recording the token again re-arms the reminder', async () => {
    await record(iso(Date.now() + 5 * DAY));
    await sweepOpGatewayStatus();
    await record(iso(Date.now() + 90 * DAY));
    await sweepOpGatewayStatus();
    expect(notices).toHaveLength(1);
    await record(iso(Date.now() + 2 * DAY));
    await sweepOpGatewayStatus();
    expect(notices).toHaveLength(2);
  });

  it('says so when the token has already expired, even with no group attached', async () => {
    await deleteAttachment(GID);
    await record(iso(Date.now() - DAY));
    await sweepOpGatewayStatus();
    expect(notices).toHaveLength(1);
    expect(notices[0]).toMatch(/expired/);
  });
});
