/**
 * Integration with core, through the real entry points only: the CLI resource
 * barrel, the modules barrel, core's default migration list, the host
 * lifecycle, core's `groups delete`, and the group-scope guard. Nothing here
 * imports the skill's resource or migration files directly, so deleting a
 * barrel line or drifting from a core API turns these red.
 *
 * Kept out: the container runtime (no Docker in tests), OneCLI (a fake fetch)
 * and op-gateway itself (temp directories stand in for its policy, status and
 * shim directories).
 */
import fs from 'fs';
import path from 'path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const TEST_DIR = '/tmp/nanoclaw-test-op-gateway-integration';

const approvals = vi.hoisted(() => ({ requestApproval: vi.fn(async () => {}) }));
vi.mock('../approvals/index.js', async () => ({
  ...(await vi.importActual<object>('../approvals/index.js')),
  requestApproval: approvals.requestApproval,
}));

vi.mock('../../container-runner.js', () => ({
  wakeContainer: vi.fn().mockResolvedValue(undefined),
  isContainerRunning: vi.fn().mockReturnValue(false),
  getActiveContainerCount: vi.fn().mockReturnValue(0),
  killContainer: vi.fn(),
  buildAgentGroupImage: vi.fn().mockResolvedValue(undefined),
}));
vi.mock('../../container-restart.js', () => ({
  restartAgentGroupContainers: vi.fn().mockResolvedValue(0),
}));
vi.mock('../../config.js', async () => ({
  ...(await vi.importActual<object>('../../config.js')),
  DATA_DIR: '/tmp/nanoclaw-test-op-gateway-integration/data',
}));

import { dispatch } from '../../cli/dispatch.js';
import type { CallerContext, ResponseFrame } from '../../cli/frame.js';
import { GROUP_SCOPE_RESOURCES, listCommands } from '../../cli/registry.js';
import { closeDb, createAgentGroup, getDb, initTestDb, runMigrations } from '../../db/index.js';
import { ensureContainerConfig } from '../../db/container-configs.js';
import { createSession } from '../../db/sessions.js';
import { getHostShutdownCallbacks, getHostStartCallbacks } from '../../host-lifecycle.js';
import type { HostStartContext } from '../../host-lifecycle.js';
// The two barrels the skill appends to. Order matches the host: modules first.
import '../index.js';
import '../../cli/resources/index.js';
// Test seams only (paths and the fake fetch), not registration.
import { setInstancesPathForTests } from './instances.js';
import { setInstructionsPathsForTests } from './instructions.js';
import { setOneCliFetchForTests } from './onecli.js';

const GID = 'ag-int-alpha';
const OTHER = 'ag-int-beta';
const SESSION = 'sess-int-alpha';
const host: CallerContext = { caller: 'host' };
const agent: CallerContext = { caller: 'agent', sessionId: SESSION, agentGroupId: GID, messagingGroupId: 'mg-int' };

const VAULT = 'vvvvvvvvvvvvvvvvvvvvvvvvv1';
const ITEM = 'iiiiiiiiiiiiiiiiiiiiiiiii1';
const dirs = {
  policy: path.join(TEST_DIR, 'main', 'policy'),
  status: path.join(TEST_DIR, 'main', 'state'),
  shim: path.join(TEST_DIR, 'main', 'shim'),
};
const readPolicy = () => JSON.parse(fs.readFileSync(path.join(dirs.policy, 'policy.json'), 'utf8'));

interface Call {
  method: string;
  path: string;
}
let calls: Call[] = [];
let nextSecret = 1;
const fakeFetch = (async (url: string | URL, init?: RequestInit) => {
  const call = { method: init?.method ?? 'GET', path: new URL(String(url)).pathname };
  calls.push(call);
  const json = (status: number, body: unknown) =>
    new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
  if (call.method === 'GET' && call.path === '/v1/agents') {
    return json(200, [
      { id: 'oc-alpha', identifier: GID },
      { id: 'oc-beta', identifier: OTHER },
    ]);
  }
  if (call.method === 'POST' && call.path === '/v1/secrets') return json(201, { id: `sec-${nextSecret++}` });
  return json(200, {});
}) as typeof fetch;

const run = (command: string, args: Record<string, unknown>, ctx: CallerContext = host): Promise<ResponseFrame> =>
  dispatch({ id: `req-${command}`, command, args }, ctx);
const ok = <T = Record<string, unknown>>(res: ResponseFrame): T => {
  if (!res.ok) throw new Error(`expected ok, got ${res.error.code}: ${res.error.message}`);
  return res.data as T;
};
const errorOf = (res: ResponseFrame) => {
  if (res.ok) throw new Error('expected an error');
  return res.error;
};
const count = async (table: string, gid = GID) =>
  (await getDb().get<{ n: number }>(`SELECT count(*) AS n FROM ${table} WHERE agent_group_id = ?`, [gid]))!.n;

beforeEach(async () => {
  fs.rmSync(TEST_DIR, { recursive: true, force: true });
  for (const d of Object.values(dirs)) fs.mkdirSync(d, { recursive: true });
  const registry = path.join(TEST_DIR, 'op-gateway-instances.json');
  fs.writeFileSync(
    registry,
    JSON.stringify({
      instances: [
        {
          name: 'main',
          hostname: 'op-gateway',
          vaults: [VAULT],
          policyDir: dirs.policy,
          statusDir: dirs.status,
          shimDir: dirs.shim,
        },
      ],
    }),
  );
  setInstancesPathForTests(registry);
  setInstructionsPathsForTests({
    block: path.resolve(__dirname, '../../../op-gateway/agent-instructions.md'),
    groupsDir: path.join(TEST_DIR, 'groups'),
  });
  calls = [];
  nextSecret = 1;
  setOneCliFetchForTests(fakeFetch);
  approvals.requestApproval.mockClear();
  process.env.OP_GATEWAY_STATUS_WAIT_MS = '50';

  // Core's default migration list: whatever the modules barrel registered joins it.
  await runMigrations(await initTestDb());
  for (const id of [GID, OTHER]) {
    await createAgentGroup({ id, name: id, folder: id, agent_provider: null, created_at: new Date().toISOString() });
    await ensureContainerConfig(id);
  }
  await createSession({
    id: SESSION,
    agent_group_id: GID,
    messaging_group_id: null,
    thread_id: 'test:op-gateway-integration',
    agent_provider: null,
    status: 'active',
    container_status: 'stopped',
    last_active: null,
    created_at: new Date().toISOString(),
  });
});

afterEach(async () => {
  delete process.env.OP_GATEWAY_STATUS_WAIT_MS;
  setOneCliFetchForTests(undefined);
  await closeDb();
  fs.rmSync(TEST_DIR, { recursive: true, force: true });
});

describe('resource registration (src/cli/resources/index.ts)', () => {
  it('the real barrel registers every ncl op-gateway command', () => {
    const names = listCommands()
      .filter((c) => c.resource === 'op-gateway')
      .map((c) => c.name)
      .sort();
    expect(names).toEqual(
      [
        'add-vault',
        'attach',
        'detach',
        'grant',
        'list',
        'record-token',
        'remove-instance',
        'remove-vault',
        'revoke',
        'rotate-bearer',
        'vaults',
      ].map((v) => `op-gateway-${v}`),
    );
    expect(GROUP_SCOPE_RESOURCES.has('op-gateway')).toBe(true);
  });
});

describe('module migration (src/modules/index.ts + runMigrations())', () => {
  it("the default migration run creates the module's tables, and attach and grant use them", async () => {
    const applied = await getDb().all<{ name: string }>('SELECT name FROM schema_version');
    expect(applied.map((r) => r.name)).toContain('module:op-gateway:tables');

    ok(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    ok(await run('op-gateway-grant', { group: GID, id: `op://${VAULT}/${ITEM}` }));
    expect(await count('op_gateway_attachments')).toBe(1);
    expect(await count('secret_grants')).toBe(1);
    expect(Object.keys(readPolicy().groups)).toEqual([GID]);
  });
});

describe('host start (onHostStart via the modules barrel)', () => {
  const ctx = (signal: AbortSignal) => ({ signal, db: getDb(), deliveryAdapter: {} }) as unknown as HostStartContext;

  it('does nothing at import time; the sweep starts with the host and stops with it', async () => {
    ok(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    ok(await run('groups-delete', { id: GID }));
    calls = [];

    // Loading the barrel registered callbacks but ran nothing: the deleted
    // group's secret is still in OneCLI.
    await new Promise((r) => setTimeout(r, 50));
    expect(calls).toEqual([]);
    expect(getHostStartCallbacks().length).toBeGreaterThan(0);

    const abort = new AbortController();
    for (const cb of getHostStartCallbacks()) await cb(ctx(abort.signal));
    await vi.waitFor(() => expect(calls).toContainEqual({ method: 'DELETE', path: '/v1/secrets/sec-1' }));

    for (const cb of [...getHostShutdownCallbacks()].reverse()) await cb();
    abort.abort();
  });
});

describe('ncl groups delete on an attached group (core command, unchanged)', () => {
  it('succeeds; the rows go with the group and the next sweep cuts access, then deletes the secret', async () => {
    ok(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    ok(await run('op-gateway-attach', { group: OTHER, instance: 'main' }));
    ok(await run('op-gateway-grant', { group: GID, id: `op://${VAULT}/${ITEM}` }));
    expect(await count('secret_grants')).toBe(1);

    expect(ok<{ deleted: string }>(await run('groups-delete', { id: GID })).deleted).toBe(GID);
    expect(await count('op_gateway_attachments')).toBe(0);
    expect(await count('secret_grants')).toBe(0);
    expect(await count('op_gateway_attachments', OTHER)).toBe(1);

    calls = [];
    const abort = new AbortController();
    const ctx = { signal: abort.signal, db: getDb(), deliveryAdapter: {} } as unknown as HostStartContext;
    for (const cb of getHostStartCallbacks()) await cb(ctx);
    await vi.waitFor(() => expect(calls).toContainEqual({ method: 'DELETE', path: '/v1/secrets/sec-1' }));
    expect(Object.keys(readPolicy().groups)).toEqual([OTHER]);
    for (const cb of [...getHostShutdownCallbacks()].reverse()) await cb();
    abort.abort();
  });
});

describe('group scope (cli_scope=group agent)', () => {
  it('may list its own group', async () => {
    ok(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    const listed = ok<{ attachment: { agent_group_id: string } }>(await run('op-gateway-list', {}, agent));
    expect(listed.attachment.agent_group_id).toBe(GID);
    expect(errorOf(await run('op-gateway-list', { group: OTHER }, agent)).code).toBe('forbidden');
  });

  it('has a grant request held for approval', async () => {
    ok(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    expect(errorOf(await run('op-gateway-grant', { id: `op://${VAULT}/${ITEM}` }, agent)).code).toBe(
      'approval-pending',
    );
    expect(approvals.requestApproval).toHaveBeenCalledTimes(1);
    expect(await count('secret_grants')).toBe(0);
  });

  it.each(['op-gateway-remove-instance', 'op-gateway-record-token'])('is refused %s', async (command) => {
    const err = errorOf(await run(command, { instance: 'main' }, agent));
    expect(err.code).not.toBe('approval-pending');
    expect(approvals.requestApproval).not.toHaveBeenCalled();
  });
});
