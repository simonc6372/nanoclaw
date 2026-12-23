/**
 * `ncl op-gateway` (seam 2): CLI dispatch against a real, fully migrated DB, a
 * fake OneCLI behind the injectable fetch, and temp directories standing in
 * for each op-gateway instance's policy, status and shim directories.
 */
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const TEST_DIR = '/tmp/nanoclaw-test-cli-op-gateway';

const approvals = vi.hoisted(() => ({ requestApproval: vi.fn() }));
vi.mock('../../modules/approvals/index.js', () => ({
  registerApprovalHandler: vi.fn(),
  requestApproval: approvals.requestApproval,
}));

const notices = vi.hoisted(() => [] as string[]);
vi.mock('../../modules/approvals/operator-notice.js', () => ({
  notifyOperator: vi.fn(async (_group: string | null, text: string) => {
    notices.push(text);
    return { delivered: true };
  }),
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

vi.mock('../../config.js', async () => {
  const actual = await vi.importActual('../../config.js');
  return {
    ...actual,
    DATA_DIR: '/tmp/nanoclaw-test-cli-op-gateway/data',
  };
});

import { closeDb, createAgentGroup, getDb, initTestDb, runMigrations } from '../../db/index.js';
import { ensureContainerConfig, getContainerConfig } from '../../db/container-configs.js';
import { createSession } from '../../db/sessions.js';
import { setInstructionsPathsForTests } from '../../modules/op-gateway/instructions.js';
import { setOneCliFetchForTests } from '../../modules/op-gateway/onecli.js';
import { sweepReleased } from '../../modules/op-gateway/released.js';
import { TIMEZONE } from '../../config.js';
import { parseZonedToUtc } from '../../timezone.js';
import { dispatch } from '../dispatch.js';
import type { CallerContext, ResponseFrame } from '../frame.js';
import './op-gateway.js';
import '../../modules/op-gateway/db/migrations.js'; // the module's tables, registered as the barrel would
// Side-effect import: core's groups-delete, unchanged; the cascade and ../../modules/op-gateway/released.ts do the rest.
import './groups.js';
import { setInstancesPathForTests } from '../../modules/op-gateway/instances.js';
import { setVaultsRunnerForTests, type SetVaultsRun, type SetVaultsResult } from '../../modules/op-gateway/vaults.js';

setInstancesPathForTests(path.join(TEST_DIR, 'op-gateway-instances.json'));

const GID = 'ag-alpha';
const OTHER = 'ag-beta';
const SESSION = 'sess-alpha';
const agent: CallerContext = { caller: 'agent', sessionId: SESSION, agentGroupId: GID, messagingGroupId: 'mg-alpha' };
const host: CallerContext = { caller: 'host' };

const VAULT_UUID = 'vvvvvvvvvvvvvvvvvvvvvvvvv1';
const ITEM_UUID = 'iiiiiiiiiiiiiiiiiiiiiiiii1';

const dirs = {
  policy: path.join(TEST_DIR, 'main', 'policy'),
  status: path.join(TEST_DIR, 'main', 'state'),
  shim: path.join(TEST_DIR, 'main', 'shim'),
};
const policyFile = () => path.join(dirs.policy, 'policy.json');
/** Replaces the policy directory with a plain file, so the next policy render throws. */
const breakPolicyDir = () => {
  fs.rmSync(dirs.policy, { recursive: true, force: true });
  fs.writeFileSync(dirs.policy, '');
};
const readPolicy = () => JSON.parse(fs.readFileSync(policyFile(), 'utf8'));

interface OneCliCall {
  method: string;
  path: string;
  body?: Record<string, unknown>;
}

/** Fake OneCLI REST API: records calls; agents exist for both groups. */
function fakeOneCli(
  opts: { failDeletes?: boolean; failAttach?: boolean; firstId?: number; onCall?: (c: OneCliCall) => void } = {},
) {
  const calls: OneCliCall[] = [];
  let next = opts.firstId ?? 1;
  const fetchImpl = (async (url: string | URL, init?: RequestInit) => {
    const u = new URL(String(url));
    const call: OneCliCall = {
      method: init?.method ?? 'GET',
      path: u.pathname,
      ...(init?.body ? { body: JSON.parse(String(init.body)) } : {}),
    };
    calls.push(call);
    opts.onCall?.(call);
    const json = (status: number, body: unknown) =>
      new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
    if (call.method === 'GET' && call.path === '/v1/agents') {
      return json(200, [
        { id: 'oc-alpha', identifier: GID },
        { id: 'oc-beta', identifier: OTHER },
      ]);
    }
    if (call.method === 'POST' && call.path === '/v1/secrets') return json(201, { id: `sec-${next++}` });
    if (call.method === 'DELETE' && opts.failDeletes) return json(500, { error: 'boom' });
    if (call.method === 'PUT' && opts.failAttach) return json(500, { error: 'boom' });
    return json(200, {});
  }) as typeof fetch;
  return { calls, fetchImpl };
}

function writeInstances(instances: unknown[]): void {
  fs.writeFileSync(path.join(TEST_DIR, 'op-gateway-instances.json'), JSON.stringify({ instances }));
}

const MAIN = {
  name: 'main',
  hostname: 'op-gateway',
  vaults: [VAULT_UUID, 'team-vault'],
  policyDir: dirs.policy,
  statusDir: dirs.status,
  shimDir: dirs.shim,
};

function run(command: string, args: Record<string, unknown>, ctx: CallerContext = host): Promise<ResponseFrame> {
  return dispatch({ id: `req-${command}`, command, args }, ctx);
}

function data<T = Record<string, unknown>>(res: ResponseFrame): T {
  if (!res.ok) throw new Error(`expected ok, got ${res.error.code}: ${res.error.message}`);
  return res.data as T;
}

function errorOf(res: ResponseFrame): { code: string; message: string } {
  if (res.ok) throw new Error('expected an error');
  return res.error;
}

const sha256 = (s: string) => crypto.createHash('sha256').update(s).digest('hex');

let onecli: ReturnType<typeof fakeOneCli>;

beforeEach(async () => {
  if (fs.existsSync(TEST_DIR)) fs.rmSync(TEST_DIR, { recursive: true });
  for (const d of Object.values(dirs)) fs.mkdirSync(d, { recursive: true });
  writeInstances([MAIN]);
  approvals.requestApproval.mockReset();
  onecli = fakeOneCli();
  setOneCliFetchForTests(onecli.fetchImpl);
  setInstructionsPathsForTests({ block: BLOCK_FILE, groupsDir: GROUPS });

  await runMigrations(await initTestDb());
  for (const id of [GID, OTHER]) {
    await createAgentGroup({ id, name: id, folder: id, agent_provider: null, created_at: new Date().toISOString() });
    await ensureContainerConfig(id);
  }
  await createSession({
    id: SESSION,
    agent_group_id: GID,
    messaging_group_id: null,
    thread_id: 'test:op-gateway',
    agent_provider: null,
    status: 'active',
    container_status: 'stopped',
    last_active: null,
    created_at: new Date().toISOString(),
  });
});

afterEach(async () => {
  notices.length = 0;
  setOneCliFetchForTests(undefined);
  await closeDb();
  if (fs.existsSync(TEST_DIR)) fs.rmSync(TEST_DIR, { recursive: true });
});

const BLOCK_FILE = path.resolve(__dirname, '../../../op-gateway/agent-instructions.md');
const GROUPS = path.join(TEST_DIR, 'groups');
const prepend = (gid = GID) => path.join(GROUPS, gid, 'instructions.prepend.md');
const readPrepend = (gid = GID) => (fs.existsSync(prepend(gid)) ? fs.readFileSync(prepend(gid), 'utf8') : null);

const mounts = async (gid = GID) => JSON.parse((await getContainerConfig(gid))!.additional_mounts) as unknown[];

describe('ncl op-gateway attach', () => {
  it('mints a bearer in OneCLI for this group only, adds the shim mount and renders the policy', async () => {
    const res = data(await run('op-gateway-attach', { group: GID, instance: 'main' }));

    const create = onecli.calls.find((c) => c.method === 'POST' && c.path === '/v1/secrets')!;
    expect(create.body).toMatchObject({
      hostPattern: 'op-gateway',
      injectionConfig: { headerName: 'Authorization', valueFormat: 'Bearer {value}' },
    });
    const bearer = create.body!.value as string;
    expect(bearer).toMatch(/^[0-9a-f]{64}$/);
    expect(onecli.calls.filter((c) => c.method === 'PUT').map((c) => c.path)).toEqual([
      '/v1/agents/oc-alpha/grants/secrets/sec-1',
    ]);

    expect(await mounts()).toEqual([{ hostPath: dirs.shim, containerPath: 'op-gateway', readonly: true }]);
    expect(String(res.note)).toMatch(/restart/i);

    const policy = readPolicy();
    expect(policy).toEqual({
      version: 1,
      instance: 'main',
      groups: { [GID]: { bearer_sha256: sha256(bearer), grants: [] } },
    });
    expect(fs.readFileSync(policyFile(), 'utf8')).not.toContain(bearer);
    expect(JSON.stringify(res)).not.toContain(bearer);
  });

  it('refuses an unknown instance without touching OneCLI', async () => {
    expect(errorOf(await run('op-gateway-attach', { group: GID, instance: 'nope' })).message).toMatch(
      /unknown op-gateway instance/,
    );
    expect(onecli.calls).toEqual([]);
    expect(await mounts()).toEqual([]);
  });

  it('two racing attaches leave one attachment and one OneCLI secret', async () => {
    const results = await Promise.all([
      run('op-gateway-attach', { group: GID, instance: 'main' }),
      run('op-gateway-attach', { group: GID, instance: 'main' }),
    ]);
    expect(results.filter((r) => r.ok)).toHaveLength(1);
    expect(errorOf(results.find((r) => !r.ok)!).message).toMatch(/already attached/);
    const created = onecli.calls.filter((c) => c.method === 'POST' && c.path === '/v1/secrets').length;
    const deleted = onecli.calls.filter((c) => c.method === 'DELETE' && c.path.startsWith('/v1/secrets/')).length;
    expect(created - deleted).toBe(1);
    expect(await mounts()).toHaveLength(1);
  });

  it('refuses a group that is already attached', async () => {
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    const before = onecli.calls.length;
    expect(errorOf(await run('op-gateway-attach', { group: GID, instance: 'main' })).message).toMatch(
      /already attached/,
    );
    expect(onecli.calls.length).toBe(before);
  });

  it('keeps other groups in the same instance policy', async () => {
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    data(await run('op-gateway-attach', { group: OTHER, instance: 'main' }));
    expect(Object.keys(readPolicy().groups).sort()).toEqual([GID, OTHER]);
  });
});

describe('ncl op-gateway detach', () => {
  it('removes the policy entry first, then the OneCLI secret and grant, then the mount', async () => {
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    const seen: Array<{ call: string; inPolicy: boolean }> = [];
    onecli = fakeOneCli({
      onCall: (c) => seen.push({ call: `${c.method} ${c.path}`, inPolicy: GID in readPolicy().groups }),
    });
    setOneCliFetchForTests(onecli.fetchImpl);

    const res = data(await run('op-gateway-detach', { group: GID }));

    const writes = seen.filter((s) => !s.call.startsWith('GET'));
    expect(writes.map((s) => s.call)).toEqual([
      'DELETE /v1/agents/oc-alpha/grants/secrets/sec-1',
      'DELETE /v1/secrets/sec-1',
    ]);
    expect(writes.every((s) => !s.inPolicy)).toBe(true);
    expect(readPolicy().groups).toEqual({});
    expect(await mounts()).toEqual([]);
    expect(res.warnings).toBeUndefined();
    expect(data<{ attachment: unknown }>(await run('op-gateway-list', { group: GID })).attachment).toBeNull();
  });

  it('warns with the leftover secret id when OneCLI cleanup fails, and still detaches', async () => {
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    setOneCliFetchForTests(fakeOneCli({ failDeletes: true }).fetchImpl);

    const res = data<{ warnings: string[] }>(await run('op-gateway-detach', { group: GID }));
    expect(res.warnings.join('\n')).toContain('sec-1');
    expect(readPolicy().groups).toEqual({});
    expect(await mounts()).toEqual([]);
  });

  it('fails on a group that is not attached', async () => {
    expect(errorOf(await run('op-gateway-detach', { group: GID })).message).toMatch(/not attached/);
  });
});

describe('ncl op-gateway list', () => {
  it('shows the attachment without the bearer hash', async () => {
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    const listed = data<{ attachment: Record<string, unknown> }>(await run('op-gateway-list', { group: GID }));
    expect(listed.attachment).toMatchObject({ agent_group_id: GID, instance: 'main', hostname: 'op-gateway' });
    expect(JSON.stringify(listed)).not.toContain(readPolicy().groups[GID].bearer_sha256);
  });

  it('is open to an agent for its own group, and denied for another group', async () => {
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    const own = data<{ attachment: { agent_group_id: string } }>(await run('op-gateway-list', {}, agent));
    expect(own.attachment.agent_group_id).toBe(GID);
    expect(errorOf(await run('op-gateway-list', { group: OTHER }, agent)).code).toBe('forbidden');
  });
});

describe('agent callers', () => {
  it.each(['op-gateway-attach', 'op-gateway-detach'])('%s is held for operator approval', async (command) => {
    const res = await run(command, { instance: 'main' }, agent);
    expect(errorOf(res).code).toBe('approval-pending');
    expect(approvals.requestApproval).toHaveBeenCalledTimes(1);
    expect(onecli.calls).toEqual([]);
  });
});

// --- grants (tickets 05, 06) ---

const STATUS_FIXTURE = JSON.parse(
  fs.readFileSync(path.join(__dirname, '../../../op-gateway/testdata/fixtures/status.json'), 'utf8'),
) as { grants: Record<string, Record<string, unknown>> };
const FIXTURE_GRANT = STATUS_FIXTURE.grants['gr-alpha-db'];
const POLICY_FIXTURE_GRANT = JSON.parse(
  fs.readFileSync(path.join(__dirname, '../../../op-gateway/testdata/fixtures/policy.json'), 'utf8'),
).groups['ag-alpha'].grants[0] as Record<string, unknown>;

/**
 * Stand-in for op-gateway: watches policy.json and writes status.json in the
 * shared fixture's shape, answering each grant with `answer(ref)`.
 */
function fakeOpGateway(answer: (ref: string) => Record<string, unknown> | 'silent') {
  const timer = setInterval(() => {
    if (!fs.existsSync(policyFile())) return;
    const policy = readPolicy() as { groups: Record<string, { grants: Array<{ id: string; ref: string }> }> };
    const grants: Record<string, unknown> = {};
    for (const g of Object.values(policy.groups)) {
      for (const gr of g.grants) {
        const a = answer(gr.ref);
        if (a !== 'silent') grants[gr.id] = a;
      }
    }
    const status = { ...STATUS_FIXTURE, loaded_at: new Date().toISOString(), grants };
    fs.writeFileSync(path.join(dirs.status, 'status.json'), JSON.stringify(status));
  }, 20);
  return () => clearInterval(timer);
}

const UUID_REF = `op://${VAULT_UUID}/${ITEM_UUID}`;
let stopGate: (() => void) | undefined;

describe('the agent instructions block', () => {
  const block = () => {
    const t = fs.readFileSync(BLOCK_FILE, 'utf8');
    return t.slice(t.indexOf('<!-- BEGIN op-gateway -->'), t.indexOf('<!-- END op-gateway -->') + 23);
  };

  it("attach appends it after the group's own instructions; unattached groups never see it", async () => {
    fs.mkdirSync(path.dirname(prepend()), { recursive: true });
    fs.writeFileSync(prepend(), '# Persona\n\nBe brief.\n');
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    expect(readPrepend()).toBe(`# Persona\n\nBe brief.\n\n${block()}\n`);
    expect(readPrepend(OTHER)).toBeNull();
  });

  it('attach creates the file when the group has none', async () => {
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    expect(readPrepend()).toBe(`${block()}\n`);
  });

  it('detach removes only the block, and a re-attach adds it once', async () => {
    fs.mkdirSync(path.dirname(prepend()), { recursive: true });
    fs.writeFileSync(prepend(), '# Persona\n\nBe brief.\n');
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    fs.appendFileSync(prepend(), '\nAdded later.\n');
    const res = data(await run('op-gateway-detach', { group: GID }));
    expect(readPrepend()).toBe('# Persona\n\nBe brief.\n\nAdded later.\n');
    expect(String(res.note)).toMatch(/restart/i);
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    data(await run('op-gateway-detach', { group: GID }));
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    expect(readPrepend()!.split('<!-- BEGIN op-gateway -->')).toHaveLength(2);
  });

  it('a missing block file still attaches, with a warning', async () => {
    setInstructionsPathsForTests({ block: path.join(TEST_DIR, 'nope.md') });
    const res = data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    expect(String(res.warnings)).toMatch(/instructions\.prepend\.md/);
    expect(await mounts()).toHaveLength(1);
    setInstructionsPathsForTests({ block: BLOCK_FILE });
  });
});

describe('ncl op-gateway grant / revoke', () => {
  beforeEach(() => {
    process.env.OP_GATEWAY_STATUS_WAIT_MS = '1500';
  });
  afterEach(() => {
    stopGate?.();
    stopGate = undefined;
    delete process.env.OP_GATEWAY_STATUS_WAIT_MS;
  });

  const grantsInPolicy = () => readPolicy().groups[GID].grants as Array<Record<string, unknown>>;

  it('refuses an unattached group with the attach hint', async () => {
    expect(errorOf(await run('op-gateway-grant', { group: GID, id: UUID_REF })).message).toBe(
      'group not attached to an op-gateway — run: ncl op-gateway attach --instance <name>',
    );
  });

  it('grants by UUID: pinned in the policy, active once op-gateway reports, shown by list', async () => {
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    stopGate = fakeOpGateway(() => FIXTURE_GRANT);

    const res = data<{ grant: Record<string, unknown> }>(await run('op-gateway-grant', { group: GID, id: UUID_REF }));
    expect(res.grant).toMatchObject({ ref: UUID_REF, state: 'active', vault_uuid: VAULT_UUID, item_uuid: ITEM_UUID });
    expect(grantsInPolicy()).toEqual([
      {
        id: res.grant.id,
        ref: UUID_REF,
        vault_uuid: VAULT_UUID,
        item_uuid: ITEM_UUID,
        field: null,
        vault_name: 'team-vault',
        item_title: 'postgres',
      },
    ]);
    // Same grant shape op-gateway is tested against.
    expect(Object.keys(grantsInPolicy()[0]).sort()).toEqual(Object.keys(POLICY_FIXTURE_GRANT).sort());

    const listed = data<{ grants: Array<Record<string, unknown>> }>(await run('op-gateway-list', { group: GID }));
    expect(listed.grants).toEqual([
      expect.objectContaining({
        id: res.grant.id,
        ref: UUID_REF,
        vault_uuid: VAULT_UUID,
        item_uuid: ITEM_UUID,
        state: 'active',
        instance: 'main',
        vault_name: 'team-vault',
        item_title: 'postgres',
      }),
    ]);
  });

  it('accepts --ref as well as the positional reference', async () => {
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    stopGate = fakeOpGateway(() => FIXTURE_GRANT);
    expect(
      data<{ grant: { ref: string } }>(await run('op-gateway-grant', { group: GID, ref: UUID_REF })).grant.ref,
    ).toBe(UUID_REF);
  });

  it('refuses a vault the instance does not serve', async () => {
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    const msg = errorOf(
      await run('op-gateway-grant', { group: GID, id: `op://${'x'.repeat(26)}/${ITEM_UUID}` }),
    ).message;
    expect(msg).toMatch(/not served by op-gateway instance main/);
    expect(grantsInPolicy()).toEqual([]);
  });

  it('refuses malformed references', async () => {
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    for (const ref of [
      'team-vault/postgres',
      'op://team-vault',
      'op://team-vault/../x',
      'op://team-vault/-x',
      'op://team-vault/postgres/',
      'op://team-vault/postgres/a/b/c',
    ]) {
      expect(errorOf(await run('op-gateway-grant', { group: GID, id: ref })).message).toMatch(
        /op:\/\/<vault>\/<item>\[\/<field>\]/,
      );
    }
    expect(grantsInPolicy()).toEqual([]);
  });

  it.each([
    ['by UUID', `${UUID_REF}/password`],
    ['by name', 'op://team-vault/postgres/password'],
    ['with a section', 'op://team-vault/postgres/db/password'],
  ])('a field grant %s is limited to its field in the policy and in list', async (_, ref) => {
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    stopGate = fakeOpGateway(() => FIXTURE_GRANT);
    const field = ref.split('/').slice(4).join('/');
    const res = data<{ grant: Record<string, unknown> }>(await run('op-gateway-grant', { group: GID, id: ref }));
    expect(res.grant).toMatchObject({ ref, field, state: 'active' });
    expect(grantsInPolicy()).toEqual([expect.objectContaining({ ref, field, item_uuid: ITEM_UUID })]);
    const listed = data<{ grants: Array<Record<string, unknown>> }>(await run('op-gateway-list', { group: GID }));
    expect(listed.grants).toEqual([expect.objectContaining({ ref, field })]);
  });

  it('an item grant and a field grant of the same item can coexist; the same field twice cannot', async () => {
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    stopGate = fakeOpGateway(() => FIXTURE_GRANT);
    data(await run('op-gateway-grant', { group: GID, id: UUID_REF }));
    const f = data<{ grant: { id: string } }>(
      await run('op-gateway-grant', { group: GID, id: `${UUID_REF}/password` }),
    );
    expect(grantsInPolicy().map((g) => g.field)).toEqual([null, 'password']);
    const msg = errorOf(await run('op-gateway-grant', { group: GID, id: 'op://team-vault/postgres/password' })).message;
    expect(msg).toMatch(/already granted/);
    expect(msg).toContain(f.grant.id);
    expect(grantsInPolicy()).toHaveLength(2);
  });

  it('refuses a duplicate grant', async () => {
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    stopGate = fakeOpGateway(() => FIXTURE_GRANT);
    const first = data<{ grant: { id: string } }>(await run('op-gateway-grant', { group: GID, id: UUID_REF }));
    const msg = errorOf(await run('op-gateway-grant', { group: GID, id: UUID_REF })).message;
    expect(msg).toMatch(/already granted/);
    expect(msg).toContain(first.grant.id);
    expect(grantsInPolicy()).toHaveLength(1);
  });

  it('revoke by id or reference removes the grant from the policy', async () => {
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    stopGate = fakeOpGateway(() => FIXTURE_GRANT);
    const a = data<{ grant: { id: string } }>(await run('op-gateway-grant', { group: GID, id: UUID_REF }));
    data(await run('op-gateway-revoke', { group: GID, id: a.grant.id }));
    expect(grantsInPolicy()).toEqual([]);

    data(await run('op-gateway-grant', { group: GID, id: UUID_REF }));
    data(await run('op-gateway-revoke', { group: GID, id: UUID_REF }));
    expect(grantsInPolicy()).toEqual([]);
    expect(data<{ grants: unknown[] }>(await run('op-gateway-list', { group: GID })).grants).toEqual([]);

    expect(errorOf(await run('op-gateway-revoke', { group: GID, id: 'gr-nope' })).message).toMatch(/no grant/);
  });

  it("revoke cannot touch another group's grant", async () => {
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    data(await run('op-gateway-attach', { group: OTHER, instance: 'main' }));
    stopGate = fakeOpGateway(() => FIXTURE_GRANT);
    const theirs = data<{ grant: { id: string } }>(await run('op-gateway-grant', { group: OTHER, id: UUID_REF }));
    expect(errorOf(await run('op-gateway-revoke', { group: GID, id: theirs.grant.id })).message).toMatch(/no grant/);
    expect(readPolicy().groups[OTHER].grants).toHaveLength(1);
  });

  it('detach removes the group grants with it', async () => {
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    stopGate = fakeOpGateway(() => FIXTURE_GRANT);
    data(await run('op-gateway-grant', { group: GID, id: UUID_REF }));
    data(await run('op-gateway-detach', { group: GID }));
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    expect(grantsInPolicy()).toEqual([]);
  });

  it.each(['op-gateway-grant', 'op-gateway-revoke'])(
    '%s from an agent is held for operator approval',
    async (command) => {
      data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
      const res = await run(command, { id: UUID_REF }, agent);
      expect(errorOf(res).code).toBe('approval-pending');
      expect(approvals.requestApproval).toHaveBeenCalledTimes(1);
      expect(grantsInPolicy()).toEqual([]);
    },
  );

  describe('drift', () => {
    const renamed = { ...FIXTURE_GRANT, state: 'name_changed', item_title: 'postgres-main' };
    const regrant = { ...FIXTURE_GRANT, state: 'needs_regrant' };

    it('list flags a renamed grant with its current names; the grant keeps its original ones', async () => {
      data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
      let answer: Record<string, unknown> = FIXTURE_GRANT;
      stopGate = fakeOpGateway(() => answer);
      const g = data<{ grant: { id: string } }>(await run('op-gateway-grant', { group: GID, id: UUID_REF })).grant;
      answer = renamed;
      await new Promise((r) => setTimeout(r, 100));
      const listed = data<{ grants: Array<Record<string, unknown>> }>(await run('op-gateway-list', { group: GID }));
      expect(listed.grants).toEqual([
        expect.objectContaining({
          id: g.id,
          state: 'name_changed',
          item_title: 'postgres',
          renamed_to: { vault_name: 'team-vault', item_title: 'postgres-main' },
        }),
      ]);
      // Still served, under the names it was granted with.
      expect(grantsInPolicy()).toEqual([expect.objectContaining({ id: g.id, item_title: 'postgres' })]);

      answer = FIXTURE_GRANT;
      await new Promise((r) => setTimeout(r, 100));
      const back = data<{ grants: Array<Record<string, unknown>> }>(await run('op-gateway-list', { group: GID }));
      expect(back.grants[0]).toMatchObject({ state: 'active' });
      expect(back.grants[0].renamed_to).toBeUndefined();
    });

    it('list shows needs_regrant, and granting it again says to revoke first', async () => {
      data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
      let answer: Record<string, unknown> = FIXTURE_GRANT;
      stopGate = fakeOpGateway(() => answer);
      const g = data<{ grant: { id: string } }>(await run('op-gateway-grant', { group: GID, id: UUID_REF })).grant;
      answer = regrant;
      await new Promise((r) => setTimeout(r, 100));
      const listed = data<{ grants: Array<Record<string, unknown>> }>(await run('op-gateway-list', { group: GID }));
      expect(listed.grants).toEqual([
        expect.objectContaining({ id: g.id, state: 'needs_regrant', item_uuid: ITEM_UUID }),
      ]);
      expect(errorOf(await run('op-gateway-grant', { group: GID, id: UUID_REF })).message).toBe(
        `${UUID_REF} needs a re-grant: revoke ${g.id} first, then grant again`,
      );
    });
  });

  describe('by name', () => {
    const NAME_REF = 'op://team-vault/postgres';

    it('starts pending, is resolved by op-gateway and pinned to the reported UUIDs', async () => {
      data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
      let sawPendingUnpinned = false;
      stopGate = fakeOpGateway((ref) => {
        const g = grantsInPolicy()[0];
        if (g && g.vault_uuid === null && g.item_uuid === null) sawPendingUnpinned = true;
        return ref === NAME_REF ? FIXTURE_GRANT : 'silent';
      });

      const res = data<{ grant: Record<string, unknown> }>(await run('op-gateway-grant', { group: GID, id: NAME_REF }));
      expect(sawPendingUnpinned).toBe(true);
      expect(res.grant).toMatchObject({
        ref: NAME_REF,
        state: 'active',
        vault_uuid: VAULT_UUID,
        item_uuid: ITEM_UUID,
        vault_name: 'team-vault',
        item_title: 'postgres',
      });
      expect(grantsInPolicy()).toEqual([
        {
          id: res.grant.id,
          ref: NAME_REF,
          vault_uuid: VAULT_UUID,
          item_uuid: ITEM_UUID,
          field: null,
          vault_name: 'team-vault',
          item_title: 'postgres',
        },
      ]);
    });

    it('refuses a name grant that resolves to an item already granted by UUID', async () => {
      data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
      stopGate = fakeOpGateway(() => FIXTURE_GRANT);
      const first = data<{ grant: { id: string } }>(await run('op-gateway-grant', { group: GID, id: UUID_REF }));
      const msg = errorOf(await run('op-gateway-grant', { group: GID, id: NAME_REF })).message;
      expect(msg).toMatch(/already granted/);
      expect(msg).toContain(first.grant.id);
      expect(grantsInPolicy().map((g) => g.id)).toEqual([first.grant.id]);
      expect(data<{ grants: unknown[] }>(await run('op-gateway-list', { group: GID })).grants).toHaveLength(1);
    });

    it.each(['not_found', 'ambiguous'])('reports %s and leaves it out of the policy', async (state) => {
      data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
      stopGate = fakeOpGateway(() => ({ state, vault_uuid: '', item_uuid: '' }));
      const res = data<{ grant: Record<string, unknown> }>(await run('op-gateway-grant', { group: GID, id: NAME_REF }));
      expect(res.grant.state).toBe(state);
      expect(grantsInPolicy()).toEqual([]);
      const listed = data<{ grants: Array<{ state: string }> }>(await run('op-gateway-list', { group: GID }));
      expect(listed.grants.map((g) => g.state)).toEqual([state]);
    });

    it('reports pending when op-gateway does not answer in time, and list picks up the answer later', async () => {
      process.env.OP_GATEWAY_STATUS_WAIT_MS = '200';
      data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
      const res = data<{ grant: Record<string, unknown> }>(await run('op-gateway-grant', { group: GID, id: NAME_REF }));
      expect(res.grant.state).toBe('pending');
      expect(grantsInPolicy()).toEqual([
        { id: res.grant.id, ref: NAME_REF, vault_uuid: null, item_uuid: null, field: null },
      ]);

      stopGate = fakeOpGateway(() => FIXTURE_GRANT);
      await new Promise((r) => setTimeout(r, 100));
      const listed = data<{ grants: Array<Record<string, unknown>> }>(await run('op-gateway-list', { group: GID }));
      expect(listed.grants[0]).toMatchObject({ state: 'active', item_uuid: ITEM_UUID });
      expect(grantsInPolicy()[0]).toMatchObject({ vault_uuid: VAULT_UUID, item_uuid: ITEM_UUID });
    });
  });
});

// --- lifecycle (ticket 10) ---

const instancesFile = () => path.join(TEST_DIR, 'op-gateway-instances.json');
const createdBearers = () =>
  onecli.calls.filter((c) => c.method === 'POST' && c.path === '/v1/secrets').map((c) => c.body!.value as string);
const rowCount = async (table: string, gid = GID) =>
  (await getDb().get<{ c: number }>(`SELECT COUNT(*) AS c FROM ${table} WHERE agent_group_id = ?`, gid))!.c;

describe('ncl groups delete on an attached group', () => {
  beforeEach(() => {
    process.env.OP_GATEWAY_STATUS_WAIT_MS = '1500';
  });
  afterEach(() => {
    stopGate?.();
    stopGate = undefined;
    delete process.env.OP_GATEWAY_STATUS_WAIT_MS;
  });

  async function attachWithGrant(): Promise<void> {
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    data(await run('op-gateway-attach', { group: OTHER, instance: 'main' }));
    stopGate = fakeOpGateway(() => FIXTURE_GRANT);
    data(await run('op-gateway-grant', { group: GID, id: UUID_REF }));
    stopGate();
    stopGate = undefined;
  }

  const released = async () =>
    getDb().all<{ onecli_secret_id: string; notified_at: string | null }>('SELECT * FROM op_gateway_released');

  it('succeeds unchanged: the cascade drops the rows and records the leftovers', async () => {
    await attachWithGrant();
    const before = onecli.calls.length;
    const res = data<{ deleted: string; warnings?: string[] }>(await run('groups-delete', { id: GID }));
    expect(res.deleted).toBe(GID);
    expect(res.warnings).toBeUndefined();
    expect(await rowCount('op_gateway_attachments')).toBe(0);
    expect(await rowCount('secret_grants')).toBe(0);
    expect(await rowCount('op_gateway_attachments', OTHER)).toBe(1);
    expect(onecli.calls.length).toBe(before); // no network inside the delete
    expect((await released()).map((r) => r.onecli_secret_id)).toEqual(['sec-1']);
  });

  it('the next sweep cuts op-gateway access first, then deletes the OneCLI secret', async () => {
    await attachWithGrant();
    data(await run('groups-delete', { id: GID }));
    const seen: Array<{ call: string; inPolicy: boolean }> = [];
    onecli = fakeOneCli({
      onCall: (c) => seen.push({ call: `${c.method} ${c.path}`, inPolicy: GID in readPolicy().groups }),
    });
    setOneCliFetchForTests(onecli.fetchImpl);

    await sweepReleased();

    expect(Object.keys(readPolicy().groups)).toEqual([OTHER]);
    expect(seen.map((s) => s.call)).toEqual(['DELETE /v1/secrets/sec-1']);
    expect(seen.every((s) => !s.inPolicy)).toBe(true);
    expect(await released()).toEqual([]);
    expect(notices).toEqual([]);
  });

  it('a OneCLI failure sends one notice naming the secret, and is retried on later sweeps', async () => {
    await attachWithGrant();
    data(await run('groups-delete', { id: GID }));
    setOneCliFetchForTests(fakeOneCli({ failDeletes: true }).fetchImpl);

    await sweepReleased();
    await sweepReleased();

    expect(Object.keys(readPolicy().groups)).toEqual([OTHER]);
    expect(notices).toHaveLength(1);
    expect(notices[0]).toContain('sec-1');
    expect(notices[0]).toContain(GID);
    expect(await released()).toHaveLength(1);

    onecli = fakeOneCli();
    setOneCliFetchForTests(onecli.fetchImpl);
    await sweepReleased();
    expect(onecli.calls.map((c) => `${c.method} ${c.path}`)).toEqual(['DELETE /v1/secrets/sec-1']);
    expect(await released()).toEqual([]);
    expect(notices).toHaveLength(1);
  });

  it('a policy that cannot be rewritten still loses the secret, and is retried until it is rewritten', async () => {
    await attachWithGrant();
    data(await run('groups-delete', { id: GID }));
    breakPolicyDir();

    await sweepReleased();
    expect(onecli.calls.filter((c) => c.method === 'DELETE').map((c) => c.path)).toEqual(['/v1/secrets/sec-1']);
    expect(notices).toHaveLength(1);
    expect(notices[0]).toMatch(/policy on op-gateway instance main could not be rewritten/);

    fs.rmSync(dirs.policy, { force: true });
    fs.mkdirSync(dirs.policy, { recursive: true });
    await sweepReleased();
    expect(Object.keys(readPolicy().groups)).toEqual([OTHER]);
    expect(onecli.calls.filter((c) => c.method === 'DELETE')).toHaveLength(1); // not deleted twice
    expect(await released()).toEqual([]);
  });

  it('a secret already deleted by hand counts as deleted', async () => {
    await attachWithGrant();
    data(await run('groups-delete', { id: GID }));
    setOneCliFetchForTests((async () => new Response('{}', { status: 404 })) as typeof fetch);
    await sweepReleased();
    expect(await released()).toEqual([]);
    expect(notices).toEqual([]);
  });

  it('records nothing for a group that was never attached, or that was detached first', async () => {
    data(await run('op-gateway-attach', { group: OTHER, instance: 'main' }));
    data(await run('groups-delete', { id: GID }));
    data(await run('op-gateway-detach', { group: OTHER }));
    data(await run('groups-delete', { id: OTHER }));
    expect(await released()).toEqual([]);
  });
});

describe('ncl op-gateway list --all and its filters (operator only)', () => {
  beforeEach(() => {
    process.env.OP_GATEWAY_STATUS_WAIT_MS = '1500';
  });
  afterEach(() => {
    stopGate?.();
    stopGate = undefined;
    delete process.env.OP_GATEWAY_STATUS_WAIT_MS;
  });

  const FIELD_REF = 'op://team-vault/postgres/password';
  const MISSING_REF = 'op://team-vault/redis';
  const PENDING_REF = 'op://team-vault/mysql';
  let answers: Record<string, Record<string, unknown> | 'silent'>;

  /** alpha holds postgres by UUID; beta holds its password field by name, a missing item and a pending one. */
  async function seed() {
    answers = {
      [UUID_REF]: FIXTURE_GRANT,
      [FIELD_REF]: FIXTURE_GRANT,
      [MISSING_REF]: { state: 'not_found', vault_uuid: null, item_uuid: null, vault_name: null, item_title: null },
      [PENDING_REF]: 'silent',
    };
    stopGate = fakeOpGateway((ref) => answers[ref] ?? 'silent');
    for (const g of [GID, OTHER]) data(await run('op-gateway-attach', { group: g, instance: 'main' }));
    data(await run('op-gateway-grant', { group: GID, id: UUID_REF }));
    data(await run('op-gateway-grant', { group: OTHER, id: FIELD_REF }));
    data(await run('op-gateway-grant', { group: OTHER, id: MISSING_REF }));
    process.env.OP_GATEWAY_STATUS_WAIT_MS = '0';
    data(await run('op-gateway-grant', { group: OTHER, id: PENDING_REF }));
  }

  type Row = { agent_group_id: string; agent_group_name: string | null; ref: string; state: string };
  const rows = async (args: Record<string, unknown>) =>
    data<{ grants: Row[] }>(await run('op-gateway-list', args)).grants.map((g) => `${g.agent_group_id} ${g.ref}`);

  it('--all shows every live grant, with group names, and every attachment', async () => {
    await seed();
    const res = data<{ grants: Row[]; attachments: Array<Record<string, unknown>> }>(
      await run('op-gateway-list', { all: true }),
    );
    expect(res.grants.map((g) => [g.agent_group_id, g.agent_group_name, g.ref, g.state])).toEqual([
      [GID, GID, UUID_REF, 'active'],
      [OTHER, OTHER, FIELD_REF, 'active'],
      [OTHER, OTHER, PENDING_REF, 'pending'],
    ]);
    expect(res.attachments).toEqual([
      expect.objectContaining({ agent_group_id: GID, agent_group_name: GID, instance: 'main', hostname: 'op-gateway' }),
      expect.objectContaining({ agent_group_id: OTHER, instance: 'main' }),
    ]);
    expect(JSON.stringify(res)).not.toContain(readPolicy().groups[GID].bearer_sha256);
  });

  it('--vault matches by UUID or name, including pending grants by name', async () => {
    await seed();
    const all = [`${GID} ${UUID_REF}`, `${OTHER} ${FIELD_REF}`, `${OTHER} ${PENDING_REF}`];
    expect(await rows({ vault: 'team-vault' })).toEqual(all);
    expect(await rows({ vault: VAULT_UUID })).toEqual([`${GID} ${UUID_REF}`, `${OTHER} ${FIELD_REF}`]);
    expect(await rows({ vault: 'other-vault' })).toEqual([]);
  });

  it('--item finds the item from its UUID alone, with the vault each grant records', async () => {
    await seed();
    const res = data<{ grants: Array<Record<string, unknown>> }>(await run('op-gateway-list', { item: ITEM_UUID }));
    expect(res.grants).toEqual([
      expect.objectContaining({ agent_group_id: GID, vault_uuid: VAULT_UUID, vault_name: 'team-vault', field: null }),
      expect.objectContaining({ agent_group_id: OTHER, vault_uuid: VAULT_UUID, field: 'password' }),
    ]);
    expect(await rows({ item: 'postgres' })).toEqual([`${GID} ${UUID_REF}`, `${OTHER} ${FIELD_REF}`]);
    expect(await rows({ item: 'mysql' })).toEqual([`${OTHER} ${PENDING_REF}`]);
  });

  it('--item op://… narrows by vault, and a field also matches whole-item grants', async () => {
    await seed();
    expect(await rows({ item: FIELD_REF })).toEqual([`${GID} ${UUID_REF}`, `${OTHER} ${FIELD_REF}`]);
    expect(await rows({ item: 'op://team-vault/postgres/username' })).toEqual([`${GID} ${UUID_REF}`]);
    expect(await rows({ item: `op://${VAULT_UUID}/${ITEM_UUID}` })).toEqual([
      `${GID} ${UUID_REF}`,
      `${OTHER} ${FIELD_REF}`,
    ]);
    expect(await rows({ item: 'op://other-vault/postgres' })).toEqual([]);
  });

  it('matches a renamed item by its new name as well as its old one', async () => {
    await seed();
    answers[UUID_REF] = { ...FIXTURE_GRANT, state: 'name_changed', item_title: 'postgres-main' };
    await new Promise((r) => setTimeout(r, 100));
    expect(await rows({ item: 'postgres-main' })).toEqual([`${GID} ${UUID_REF}`]);
    expect(await rows({ item: 'postgres' })).toEqual([`${GID} ${UUID_REF}`, `${OTHER} ${FIELD_REF}`]);
  });

  it('--instance narrows to one instance and refuses an unknown one', async () => {
    await seed();
    expect(await rows({ instance: 'main' })).toHaveLength(3);
    expect(errorOf(await run('op-gateway-list', { instance: 'nope' })).message).toMatch(/nope/);
  });

  it('refuses agents, even for their own group, and refuses --group with --all', async () => {
    await seed();
    for (const args of [{ all: true }, { vault: 'team-vault' }, { item: ITEM_UUID }, { instance: 'main' }]) {
      expect(errorOf(await run('op-gateway-list', args, agent)).message).toMatch(/operator-only/);
    }
    expect(data<{ grants: unknown[] }>(await run('op-gateway-list', {}, agent)).grants).toHaveLength(1);
    expect(errorOf(await run('op-gateway-list', { all: true, group: GID })).message).toMatch(/--group cannot/);
  });
});

describe('ncl op-gateway remove-instance', () => {
  const SPARE = { ...MAIN, name: 'spare', hostname: 'op-gateway-spare' };

  it('refuses while groups are attached, listing them, and keeps the registry as it was', async () => {
    writeInstances([MAIN, SPARE]);
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    data(await run('op-gateway-attach', { group: OTHER, instance: 'main' }));
    const before = fs.readFileSync(instancesFile(), 'utf8');

    const err = errorOf(await run('op-gateway-remove-instance', { instance: 'main' }));
    expect(err.message).toContain(GID);
    expect(err.message).toContain(OTHER);
    expect(err.message).toMatch(/detach/);
    expect(fs.readFileSync(instancesFile(), 'utf8')).toBe(before);
  });

  it('removes an instance with no groups attached and keeps the others', async () => {
    writeInstances([MAIN, SPARE]);
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));

    const res = data(await run('op-gateway-remove-instance', { instance: 'spare' }));
    expect(res).toMatchObject({ removed: 'spare' });
    const left = JSON.parse(fs.readFileSync(instancesFile(), 'utf8')).instances as Array<{ name: string }>;
    expect(left.map((i) => i.name)).toEqual(['main']);
    expect(errorOf(await run('op-gateway-remove-instance', { instance: 'spare' })).message).toMatch(
      /unknown op-gateway instance/,
    );
  });

  it.each(['group', 'global'])(
    'is operator-only: refused for an agent at cli_scope %s, never queued',
    async (scope) => {
      await getDb().run('UPDATE container_configs SET cli_scope = ? WHERE agent_group_id = ?', scope, GID);
      const err = errorOf(await run('op-gateway-remove-instance', { instance: 'main' }, agent));
      expect(err.code).toBe('forbidden');
      expect(err.message).toContain('operator-only');
      expect(approvals.requestApproval).not.toHaveBeenCalled();
    },
  );
});

describe('ncl op-gateway rotate-bearer', () => {
  it('replaces the bearer in op-gateway and OneCLI: the old one stops matching, the new one is attached', async () => {
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    data(await run('op-gateway-attach', { group: OTHER, instance: 'main' }));
    const [oldBearer] = createdBearers();
    const otherHash = readPolicy().groups[OTHER].bearer_sha256;
    const seen: Array<{ call: string; hash: string }> = [];
    onecli = fakeOneCli({
      firstId: 3,
      onCall: (c) => seen.push({ call: `${c.method} ${c.path}`, hash: readPolicy().groups[GID].bearer_sha256 }),
    });
    setOneCliFetchForTests(onecli.fetchImpl);

    const res = data(await run('op-gateway-rotate-bearer', { group: GID }));

    const [newBearer] = createdBearers();
    expect(newBearer).toMatch(/^[0-9a-f]{64}$/);
    expect(newBearer).not.toBe(oldBearer);
    expect(readPolicy().groups[GID].bearer_sha256).toBe(sha256(newBearer));
    expect(readPolicy().groups[OTHER].bearer_sha256).toBe(otherHash);
    const writes = seen.filter((s) => !s.call.startsWith('GET')).map((s) => s.call);
    expect(writes).toEqual([
      'POST /v1/secrets',
      'DELETE /v1/agents/oc-alpha/grants/secrets/sec-1',
      'PUT /v1/agents/oc-alpha/grants/secrets/sec-3',
      'DELETE /v1/secrets/sec-1',
    ]);
    // The old secret is detached only once op-gateway no longer accepts the old bearer.
    const detach = seen.find((s) => s.call === 'DELETE /v1/agents/oc-alpha/grants/secrets/sec-1')!;
    expect(detach.hash).toBe(sha256(newBearer));
    expect(String(res.note)).toMatch(/no restart/i);
    expect(JSON.stringify(res)).not.toContain(newBearer);
    expect(await mounts()).toEqual([{ hostPath: dirs.shim, containerPath: 'op-gateway', readonly: true }]);
  });

  it('keeps the grants and records the new OneCLI secret, so a later detach removes it', async () => {
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    data(await run('op-gateway-rotate-bearer', { group: GID }));
    onecli = fakeOneCli();
    setOneCliFetchForTests(onecli.fetchImpl);
    data(await run('op-gateway-detach', { group: GID }));
    expect(onecli.calls.filter((c) => c.method === 'DELETE').map((c) => c.path)).toEqual([
      '/v1/agents/oc-alpha/grants/secrets/sec-2',
      '/v1/secrets/sec-2',
    ]);
  });

  it('warns with the old secret id when it cannot be deleted, and still rotates', async () => {
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    setOneCliFetchForTests(fakeOneCli({ failDeletes: true, firstId: 2 }).fetchImpl);
    const res = data<{ warnings: string[] }>(await run('op-gateway-rotate-bearer', { group: GID }));
    expect(res.warnings.join('\n')).toContain('sec-1');
    expect(readPolicy().groups[GID].bearer_sha256).not.toBe(undefined);
  });

  it('fails with a rerun hint when the new secret cannot be attached, and a rerun completes it', async () => {
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    setOneCliFetchForTests(fakeOneCli({ failAttach: true, firstId: 2 }).fetchImpl);
    expect(errorOf(await run('op-gateway-rotate-bearer', { group: GID })).message).toMatch(
      /attaching OneCLI secret sec-2 .*run rotate-bearer again/,
    );
    onecli = fakeOneCli({ firstId: 3 });
    setOneCliFetchForTests(onecli.fetchImpl);
    data(await run('op-gateway-rotate-bearer', { group: GID }));
    expect(onecli.calls.map((c) => `${c.method} ${c.path}`)).toContain('PUT /v1/agents/oc-alpha/grants/secrets/sec-3');
    expect(readPolicy().groups[GID].bearer_sha256).toBe(sha256(createdBearers()[0]));
  });

  it('keeps the old bearer and deletes the new secret when the policy cannot be rewritten', async () => {
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    onecli = fakeOneCli({ firstId: 2 });
    setOneCliFetchForTests(onecli.fetchImpl);
    breakPolicyDir();
    expect(errorOf(await run('op-gateway-rotate-bearer', { group: GID })).message).toMatch(/policy/);
    const row = await getDb().get<{ onecli_secret_id: string }>(
      'SELECT onecli_secret_id FROM op_gateway_attachments WHERE agent_group_id = ?',
      GID,
    );
    expect(row?.onecli_secret_id).toBe('sec-1');
    expect(onecli.calls.filter((c) => c.method !== 'GET').map((c) => `${c.method} ${c.path}`)).toEqual([
      'POST /v1/secrets',
      'DELETE /v1/secrets/sec-2',
    ]);
  });

  it('changes nothing when OneCLI cannot create the new secret', async () => {
    data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    const before = readPolicy();
    setOneCliFetchForTests((async () => new Response('{}', { status: 500 })) as typeof fetch);
    expect(errorOf(await run('op-gateway-rotate-bearer', { group: GID })).message).toMatch(/OneCLI/);
    expect(readPolicy()).toEqual(before);
  });

  it('fails on a group that is not attached, and is held for approval for an agent', async () => {
    expect(errorOf(await run('op-gateway-rotate-bearer', { group: GID })).message).toMatch(/not attached/);
    expect(errorOf(await run('op-gateway-rotate-bearer', {}, agent)).code).toBe('approval-pending');
  });
});

describe('ncl op-gateway record-token', () => {
  const DAY = 24 * 60 * 60 * 1000;

  it('records a 90-day expiry by default and a reminder 10 days before it', async () => {
    const t0 = Date.now();
    const res = data<{ instance: string; expires_at: string; remind_at: string }>(
      await run('op-gateway-record-token', { instance: 'main' }),
    );
    expect(res.instance).toBe('main');
    const expires = Date.parse(res.expires_at);
    expect(expires - t0).toBeGreaterThanOrEqual(90 * DAY - 1000);
    expect(expires - t0).toBeLessThanOrEqual(90 * DAY + 5000);
    expect(expires - Date.parse(res.remind_at)).toBe(10 * DAY);
  });

  it('takes an explicit expiry, and recording again replaces the reminder', async () => {
    data(await run('op-gateway-record-token', { instance: 'main', expires: '2027-03-15T00:00:00Z' }));
    const res = data<{ expires_at: string; remind_at: string }>(
      await run('op-gateway-record-token', { instance: 'main', expires: '2027-06-01T00:00:00Z' }),
    );
    expect(res).toMatchObject({ expires_at: '2027-06-01T00:00:00.000Z', remind_at: '2027-05-22T00:00:00.000Z' });
    const rows = await getDb().all('SELECT * FROM op_gateway_connect_tokens');
    expect(rows).toHaveLength(1);
  });

  it('reads a bare date as midnight in the install timezone', async () => {
    const res = data<{ expires_at: string }>(
      await run('op-gateway-record-token', { instance: 'main', expires: '2027-03-15' }),
    );
    expect(res.expires_at).toBe(parseZonedToUtc('2027-03-15T00:00:00', TIMEZONE).toISOString());
  });

  it('refuses an unknown instance and an unparseable date', async () => {
    expect(errorOf(await run('op-gateway-record-token', { instance: 'nope' })).message).toMatch(
      /unknown op-gateway instance/,
    );
    expect(errorOf(await run('op-gateway-record-token', { instance: 'main', expires: 'soon' })).message).toMatch(
      /--expires/,
    );
  });

  it.each(['group', 'global'])(
    'is operator-only: refused for an agent at cli_scope %s, never queued',
    async (scope) => {
      await getDb().run('UPDATE container_configs SET cli_scope = ? WHERE agent_group_id = ?', scope, GID);
      const err = errorOf(await run('op-gateway-record-token', { instance: 'main' }, agent));
      expect(err.code).toBe('forbidden');
      expect(err.message).toContain('operator-only');
      expect(approvals.requestApproval).not.toHaveBeenCalled();
    },
  );
});

describe('the vaults an instance serves: what its token can read', () => {
  const V1 = VAULT_UUID;
  const V2 = 'w'.repeat(25) + '2';
  const V3 = 'x'.repeat(25) + '3';
  const reported = [
    { id: V1, name: 'team-vault' },
    { id: V2, name: 'other-vault' },
  ];
  const statusFile = () => path.join(dirs.status, 'status.json');
  /** What op-gateway writes; `vaults: null` leaves the key out, as a gateway that cannot list them does. */
  const writeStatus = (vaults: Array<{ id: string; name: string }> | null) =>
    fs.writeFileSync(
      statusFile(),
      JSON.stringify({
        version: 1,
        instance: 'main',
        loaded_at: new Date().toISOString(),
        load: { ok: true, error: null },
        grants: {},
        ...(vaults ? { vaults } : {}),
      }),
    );

  let runs: SetVaultsRun[];
  /** Stands in for set-vaults.sh: records the call, then lets `effect` change what the gateway reports. */
  const fakeScript = (result: SetVaultsResult, effect?: (r: SetVaultsRun) => void) =>
    setVaultsRunnerForTests(async (r) => {
      runs.push(r);
      if (result.code === 0) effect?.(r);
      return result;
    });

  beforeEach(() => {
    runs = [];
    process.env.OP_GATEWAY_STATUS_WAIT_MS = '0';
    process.env.OP_GATEWAY_VAULT_WAIT_MS = '300';
  });
  afterEach(() => {
    setVaultsRunnerForTests(undefined);
    delete process.env.OP_GATEWAY_STATUS_WAIT_MS;
    delete process.env.OP_GATEWAY_VAULT_WAIT_MS;
  });

  describe('grant checks the token, not the registry', () => {
    beforeEach(async () => {
      data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
    });

    it('accepts a reported vault by UUID or name', async () => {
      writeStatus(reported);
      data(await run('op-gateway-grant', { group: GID, id: `op://${V2}/${ITEM_UUID}` }));
      data(await run('op-gateway-grant', { group: GID, id: 'op://other-vault/postgres' }));
    });

    it('refuses a vault the registry lists but the token cannot read, and tells the operator what to run', async () => {
      writeStatus([{ id: V2, name: 'other-vault' }]); // MAIN's older list still names V1 and team-vault
      const msg = errorOf(await run('op-gateway-grant', { group: GID, id: `op://${V1}/${ITEM_UUID}` })).message;
      expect(msg).toMatch(/not served by op-gateway instance main/);
      expect(msg).toContain('ncl op-gateway add-vault');
    });

    it("falls back to the registry's older list until the gateway has reported", async () => {
      writeStatus(null);
      data(await run('op-gateway-grant', { group: GID, id: `op://${V1}/${ITEM_UUID}` }));
    });

    it('says so when nothing is known about the instance, rather than calling every vault unserved', async () => {
      writeInstances([{ ...MAIN, vaults: undefined }]);
      const msg = errorOf(await run('op-gateway-grant', { group: GID, id: `op://${V1}/${ITEM_UUID}` })).message;
      expect(msg).toMatch(/has not reported which vaults/);
    });

    it('treats a reported empty list as a token that reads nothing', async () => {
      writeStatus([]);
      expect(errorOf(await run('op-gateway-grant', { group: GID, id: `op://${V1}/${ITEM_UUID}` })).message).toMatch(
        /not served/,
      );
    });
  });

  describe('ncl op-gateway vaults', () => {
    it('shows what the token reads, where that came from', async () => {
      writeStatus(reported);
      const r = data<{ instances: Array<{ instance: string; source: string; vaults: unknown[] }> }>(
        await run('op-gateway-vaults', {}),
      );
      expect(r.instances).toEqual([{ instance: 'main', source: 'token', vaults: reported }]);
    });

    it("says the list is the registry's when the gateway has not reported", async () => {
      const r = data<{ instances: Array<{ source: string; note?: string }> }>(
        await run('op-gateway-vaults', { instance: 'main' }),
      );
      expect(r.instances[0].source).toBe('registry');
      expect(r.instances[0].note).toMatch(/has not reported/);
    });

    it('ignores vault entries that are not UUIDs', async () => {
      fs.writeFileSync(
        statusFile(),
        JSON.stringify({
          instance: 'main',
          vaults: [
            { id: 'not-a-uuid', name: 'x' },
            { id: V1, name: 'team-vault' },
          ],
        }),
      );
      const r = data<{ instances: Array<{ vaults: unknown[] }> }>(await run('op-gateway-vaults', {}));
      expect(r.instances[0].vaults).toEqual([{ id: V1, name: 'team-vault' }]);
    });

    it('does not trust a status file written for another instance', async () => {
      fs.writeFileSync(statusFile(), JSON.stringify({ instance: 'other', vaults: reported }));
      const r = data<{ instances: Array<{ source: string }> }>(await run('op-gateway-vaults', {}));
      expect(r.instances[0].source).toBe('registry');
    });
  });

  describe('ncl op-gateway add-vault', () => {
    it('runs set-vaults.sh, waits for the gateway to report the vault, and returns the new list', async () => {
      writeStatus(reported);
      fakeScript({ code: 0, output: 'minting a token\ndone' }, () =>
        writeStatus([...reported, { id: V3, name: 'new-vault' }]),
      );
      const r = data<{ changed: boolean; vaults: Array<{ id: string }>; log: string[] }>(
        await run('op-gateway-add-vault', { instance: 'main', vault: 'new-vault', server: 'my-connect' }),
      );
      expect(runs).toEqual([{ instance: 'main', action: 'add', vault: 'new-vault', server: 'my-connect' }]);
      expect(r.changed).toBe(true);
      expect(r.vaults.map((v) => v.id)).toEqual([V1, V2, V3]);
      expect(r.log).toContain('done');
    });

    it('takes the vault as the positional argument too', async () => {
      writeStatus(reported);
      fakeScript({ code: 0, output: '' }, () => writeStatus([...reported, { id: V3, name: 'new-vault' }]));
      data(await run('op-gateway-add-vault', { instance: 'main', id: V3 }));
      expect(runs[0]).toMatchObject({ vault: V3 });
    });

    it('does nothing for a vault the token already reads, by name or UUID', async () => {
      writeStatus(reported);
      fakeScript({ code: 0, output: '' });
      for (const v of ['team-vault', V2]) {
        expect(data(await run('op-gateway-add-vault', { instance: 'main', vault: v }))).toMatchObject({
          changed: false,
        });
      }
      expect(runs).toEqual([]);
    });

    it('stops with the command to run from a signed-in shell when op has no session', async () => {
      writeStatus(reported);
      fakeScript({ code: 78, output: 'op is not signed in' });
      const msg = errorOf(
        await run('op-gateway-add-vault', { instance: 'main', vault: "O'Neil vault", server: 'srv' }),
      ).message;
      expect(msg).toMatch(/nothing was changed/);
      expect(msg).toContain(`op-gateway/scripts/set-vaults.sh main add 'O'\\''Neil vault' --server 'srv'`);
    });

    it("reports the script's own error and changes no state", async () => {
      writeStatus(reported);
      fakeScript({ code: 1, output: "error: no vault 'nope' in example.1password.com" });
      const msg = errorOf(await run('op-gateway-add-vault', { instance: 'main', vault: 'nope' })).message;
      expect(msg).toMatch(/failed \(exit 1\)/);
      expect(msg).toContain("no vault 'nope'");
      expect(JSON.parse(fs.readFileSync(statusFile(), 'utf8')).vaults).toEqual(reported);
    });

    it('notes that the gateway has not reported yet when the token was replaced but the list did not change in time', async () => {
      writeStatus(reported);
      fakeScript({ code: 0, output: 'done' });
      const r = data<{ changed: boolean; note?: string }>(
        await run('op-gateway-add-vault', { instance: 'main', vault: V3 }),
      );
      expect(r.changed).toBe(true);
      expect(r.note).toMatch(/has not reported the new vault list/);
    });

    it('does not wait for the gateway, and says to run gateway-up.sh, when the script reports exit 75', async () => {
      writeStatus(reported);
      fakeScript({ code: 75, output: 'the running gateway still uses the OneCLI agent op-gate' });
      const started = Date.now();
      const r = data<{ changed: boolean; restart_needed?: boolean; note?: string; log: string[] }>(
        await run('op-gateway-add-vault', { instance: 'main', vault: V3 }),
      );
      expect(Date.now() - started).toBeLessThan(250);
      expect(r).toMatchObject({ changed: true, restart_needed: true });
      expect(r.note).toContain('op-gateway/scripts/gateway-up.sh main');
      expect(r.log.join('\n')).toContain('op-gate');
    });

    it('still runs when the gateway has never reported (a first add on an older install)', async () => {
      fakeScript({ code: 0, output: '' }, () => writeStatus([{ id: V3, name: 'new-vault' }]));
      data(await run('op-gateway-add-vault', { instance: 'main', vault: V3, server: 'srv' }));
      expect(runs).toHaveLength(1);
    });

    it('refuses an unknown instance, a missing vault and option-looking vaults without running anything', async () => {
      fakeScript({ code: 0, output: '' });
      expect(errorOf(await run('op-gateway-add-vault', { instance: 'nope', vault: V3 })).message).toMatch(
        /unknown op-gateway instance/,
      );
      expect(errorOf(await run('op-gateway-add-vault', { vault: V3 })).message).toMatch(/--instance is required/);
      expect(errorOf(await run('op-gateway-add-vault', { instance: 'main' })).message).toMatch(
        /vault name or UUID is required/,
      );
      expect(errorOf(await run('op-gateway-add-vault', { instance: 'main', vault: '--server=x' })).message).toMatch(
        /invalid vault/,
      );
      expect(runs).toEqual([]);
    });
  });

  describe('ncl op-gateway remove-vault', () => {
    it('runs set-vaults.sh and waits until the gateway stops reporting the vault', async () => {
      writeStatus(reported);
      fakeScript({ code: 0, output: 'done' }, () => writeStatus([reported[0]]));
      const r = data<{ changed: boolean; vaults: Array<{ id: string }> }>(
        await run('op-gateway-remove-vault', { instance: 'main', vault: 'other-vault' }),
      );
      expect(runs).toEqual([{ instance: 'main', action: 'remove', vault: 'other-vault' }]);
      expect(r.vaults.map((v) => v.id)).toEqual([V1]);
    });

    it('refuses a vault the token does not read', async () => {
      writeStatus(reported);
      fakeScript({ code: 0, output: '' });
      expect(errorOf(await run('op-gateway-remove-vault', { instance: 'main', vault: V3 })).message).toMatch(
        /does not serve/,
      );
      expect(runs).toEqual([]);
    });

    it("refuses to remove the instance's only vault", async () => {
      writeStatus([reported[0]]);
      fakeScript({ code: 0, output: '' });
      expect(errorOf(await run('op-gateway-remove-vault', { instance: 'main', vault: V1 })).message).toMatch(
        /only vault/,
      );
      expect(runs).toEqual([]);
    });

    it('refuses while a group holds a grant on the vault, named by UUID or by name, until it is revoked', async () => {
      writeStatus(reported);
      fakeScript({ code: 0, output: 'done' }, () => writeStatus([reported[1]]));
      data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
      const g = data<{ grant: { id: string } }>(
        await run('op-gateway-grant', { group: GID, id: `op://${V1}/${ITEM_UUID}` }),
      );
      for (const v of [V1, 'team-vault']) {
        const msg = errorOf(await run('op-gateway-remove-vault', { instance: 'main', vault: v })).message;
        expect(msg).toContain(g.grant.id);
        expect(msg).toMatch(/revoke them first/);
      }
      expect(runs).toEqual([]);

      data(await run('op-gateway-revoke', { group: GID, id: g.grant.id }));
      data(await run('op-gateway-remove-vault', { instance: 'main', vault: 'team-vault' }));
      expect(runs).toHaveLength(1);
    });

    it('lets a grant on another vault, or on another instance, stand', async () => {
      writeStatus(reported);
      fakeScript({ code: 0, output: '' }, () => writeStatus([reported[0]]));
      data(await run('op-gateway-attach', { group: GID, instance: 'main' }));
      data(await run('op-gateway-grant', { group: GID, id: `op://${V1}/${ITEM_UUID}` }));
      data(await run('op-gateway-remove-vault', { instance: 'main', vault: V2 }));
    });

    it('stops with the shell command when op has no session', async () => {
      writeStatus(reported);
      fakeScript({ code: 78, output: '' });
      expect(errorOf(await run('op-gateway-remove-vault', { instance: 'main', vault: V2 })).message).toContain(
        `op-gateway/scripts/set-vaults.sh main remove '${V2}'`,
      );
    });
  });

  describe('operator only', () => {
    it.each(['add-vault', 'remove-vault', 'vaults'])(
      '%s is refused for an agent at every scope, and never queued',
      async (verb) => {
        for (const scope of ['group', 'global']) {
          await getDb().run('UPDATE container_configs SET cli_scope = ? WHERE agent_group_id = ?', scope, GID);
          const err = errorOf(await run(`op-gateway-${verb}`, { instance: 'main', vault: V3 }, agent));
          expect(err.code).toBe('forbidden');
          expect(err.message).toContain('operator-only');
        }
        expect(approvals.requestApproval).not.toHaveBeenCalled();
      },
    );
  });
});
