import { describe, expect, it } from 'vitest';

import { createOneCliSecrets } from './onecli-secrets.js';

const VALUE = 'bearer-fixture-not-a-secret';

/** A OneCLI management API holding agents, secrets and grants, observed only through HTTP. */
function fakeOneCli() {
  const secrets = new Map<string, Record<string, unknown>>();
  const grants = new Map<string, Set<string>>([['oc-g1', new Set()]]);
  const calls: Array<{ method: string; path: string; body?: string; auth?: string }> = [];
  let next = 1;
  let failNext: { status: number; body: unknown } | null = null;
  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  const fetchImpl = (async (url: string | URL | Request, init?: RequestInit) => {
    const { pathname } = new URL(String(url));
    const method = init?.method ?? 'GET';
    const headers = (init?.headers ?? {}) as Record<string, string>;
    calls.push({ method, path: pathname, body: init?.body as string | undefined, auth: headers.Authorization });
    if (failNext) {
      const f = failNext;
      failNext = null;
      return json(f.body, f.status);
    }
    if (pathname === '/v1/agents' && method === 'GET')
      return json([
        { id: 'oc-default', identifier: 'default' },
        { id: 'oc-g1', identifier: 'g1' },
      ]);
    if (pathname === '/v1/secrets' && method === 'POST') {
      const id = `sec-${next++}`;
      secrets.set(id, { id, ...JSON.parse(String(init?.body)) });
      return json({ id, name: 'x', preview: 'bear…' }, 201);
    }
    const s = /^\/v1\/secrets\/([^/]+)$/.exec(pathname);
    if (s && method === 'DELETE') {
      const id = decodeURIComponent(s[1]);
      if (!secrets.delete(id)) return json({ error: { message: 'Secret not found.' } }, 404);
      return new Response(null, { status: 204 });
    }
    const g = /^\/v1\/agents\/([^/]+)\/grants\/secrets\/([^/]+)$/.exec(pathname);
    if (g) {
      const held = grants.get(decodeURIComponent(g[1]));
      if (!held) return json({ error: { message: 'Agent not found.' } }, 404);
      if (method === 'PUT') held.add(decodeURIComponent(g[2]));
      else if (method === 'DELETE') held.delete(decodeURIComponent(g[2]));
      return json({});
    }
    return json({ error: { message: 'unexpected' } }, 500);
  }) as typeof fetch;
  return {
    fetch: fetchImpl,
    calls,
    secrets,
    held: (agentId: string) => [...(grants.get(agentId) ?? [])],
    failNext(status: number, body: unknown) {
      failNext = { status, body };
    },
  };
}

const client = (gw: ReturnType<typeof fakeOneCli>) =>
  createOneCliSecrets({ baseUrl: 'http://gw.test/', apiKey: 'mgmt-key', projectId: 'p1', fetchImpl: gw.fetch });

const bearerSecret = {
  name: 'op-gateway g1',
  value: VALUE,
  hostPattern: 'op-gateway-main',
  headerName: 'Authorization',
  valueFormat: 'Bearer {value}',
};

describe('OneCLI secrets client', () => {
  it('creates a generic header-injected secret and returns its id', async () => {
    const gw = fakeOneCli();
    const id = await client(gw).createSecret(bearerSecret);
    expect(id).toBe('sec-1');
    expect(gw.secrets.get('sec-1')).toEqual({
      id: 'sec-1',
      name: 'op-gateway g1',
      type: 'generic',
      valueSource: 'inline',
      value: VALUE,
      hostPattern: 'op-gateway-main',
      injectionConfig: { headerName: 'Authorization', valueFormat: 'Bearer {value}' },
    });
    expect(gw.calls[0].auth).toBe('Bearer mgmt-key');
  });

  it('attaches and detaches a secret for the agent whose identifier is the agent group id', async () => {
    const gw = fakeOneCli();
    const c = client(gw);
    await c.attachSecret('g1', 'sec-9');
    expect(gw.held('oc-g1')).toEqual(['sec-9']);
    await c.detachSecret('g1', 'sec-9');
    expect(gw.held('oc-g1')).toEqual([]);
  });

  it('deletes a secret by id', async () => {
    const gw = fakeOneCli();
    const c = client(gw);
    const id = await c.createSecret(bearerSecret);
    await c.deleteSecret(id);
    expect(gw.secrets.size).toBe(0);
  });

  it('fails clearly for an unknown agent group', async () => {
    const gw = fakeOneCli();
    await expect(client(gw).attachSecret('nope', 'sec-1')).rejects.toThrow('OneCLI agent nope not found');
  });

  it('surfaces OneCLI status and message, never the secret value', async () => {
    const gw = fakeOneCli();
    gw.failNext(409, { error: { message: `Secret name taken (value ${VALUE})` } });
    const err = await client(gw)
      .createSecret(bearerSecret)
      .catch((e: Error) => e);
    expect(err).toBeInstanceOf(Error);
    expect((err as Error).message).toContain('409');
    expect((err as Error).message).toContain('Secret name taken');
    expect((err as Error).message).not.toContain(VALUE);
  });

  it('a create whose response carries no id is an error, without echoing the response', async () => {
    const gw = fakeOneCli();
    gw.failNext(200, { preview: VALUE });
    const err = await client(gw)
      .createSecret(bearerSecret)
      .catch((e: Error) => e);
    expect((err as Error).message).toMatch(/did not return a secret id/);
    expect((err as Error).message).not.toContain(VALUE);
  });

  it('refuses an empty value without calling OneCLI', async () => {
    const gw = fakeOneCli();
    await expect(client(gw).createSecret({ ...bearerSecret, value: '' })).rejects.toThrow(/empty/);
    expect(gw.calls).toEqual([]);
  });

  it('a delete failure reports the status and the secret id', async () => {
    const gw = fakeOneCli();
    await expect(client(gw).deleteSecret('sec-missing')).rejects.toThrow(/404.*sec-missing|sec-missing.*404/);
  });
});
