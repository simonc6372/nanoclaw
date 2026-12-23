/**
 * op-gateway/scripts/set-vaults.sh and the connect-token.sh options it relies on,
 * run for real against fake `op`, `onecli` and `ncl` binaries on PATH. The scripts
 * are copied into a temp tree, because they find the data directory from their own
 * location. Nothing here talks to 1Password, OneCLI or Docker.
 */
import { execFileSync, spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const SCRIPTS = path.resolve(__dirname, '../../../op-gateway/scripts');

const V1 = 'a'.repeat(25) + '1';
const V2 = 'b'.repeat(25) + '2';
const V3 = 'c'.repeat(25) + '3';
const VAULTS: Record<string, string> = { 'vault-one': V1, 'vault-two': V2, 'vault-three': V3 };

const FAKE_OP = `#!/usr/bin/env bash
echo "op $*" >> "$FAKE/calls.log"
case "$1 $2" in
  "whoami "*) [ -f "$FAKE/signed-out" ] && exit 1; echo ok ;;
  "vault get") f="$FAKE/vaults/$3.json"; [ -f "$f" ] || { echo "no such vault" >&2; exit 1; }; cat "$f" ;;
  "connect vault") [ -f "$FAKE/grant-fails" ] && { echo "already granted" >&2; exit 1; }; echo granted ;;
  "connect token")
    case "$3" in
      create) [ -f "$FAKE/mint-fails" ] && { echo "[ERROR] refused" >&2; exit 1; }; echo "tok-secret-value" ;;
      list) cat "$FAKE/tokens.json" ;;
      delete) echo deleted ;;
    esac ;;
esac
`;

const FAKE_ONECLI = `#!/usr/bin/env bash
echo "onecli $*" >> "$FAKE/calls.log"
case "$1 $2" in
  "agents list") cat "$FAKE/agents.json" ;;
  "agents create") jq --arg i "$6" '. + [{"id":"agent-new","identifier":$i,"accessToken":"new-access"}]' "$FAKE/agents.json" > "$FAKE/agents.tmp" && mv "$FAKE/agents.tmp" "$FAKE/agents.json" ;;
  "agents grants") ;;
  "secrets list") cat "$FAKE/secrets.json" ;;
  "secrets create") id="new-secret-$RANDOM$RANDOM"; echo "$id" > "$FAKE/last-secret"; jq --arg id "$id" '. + [{"id":$id,"name":"op-connect-token-main"}]' "$FAKE/secrets.json" > "$FAKE/secrets.tmp" && mv "$FAKE/secrets.tmp" "$FAKE/secrets.json" ;;
  "secrets delete") shift 2; id=$2; jq --arg id "$id" 'map(select(.id!=$id))' "$FAKE/secrets.json" > "$FAKE/secrets.tmp" && mv "$FAKE/secrets.tmp" "$FAKE/secrets.json" ;;
esac
`;

let tmp: string;
let fake: string;
let data: string;

const instanceEnv = () => fs.readFileSync(path.join(data, 'instance.env'), 'utf8');
const calls = () =>
  fs.existsSync(path.join(fake, 'calls.log')) ? fs.readFileSync(path.join(fake, 'calls.log'), 'utf8') : '';
const writeStatus = (vaultIds: string[] | null) =>
  fs.writeFileSync(
    path.join(data, 'state', 'status.json'),
    JSON.stringify({
      version: 1,
      instance: 'main',
      ...(vaultIds ? { vaults: vaultIds.map((id) => ({ id, name: id })) } : {}),
    }),
  );

beforeEach(() => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'op-gateway-set-vaults-'));
  fake = path.join(tmp, 'fake');
  data = path.join(tmp, 'data', 'op-gateway-main');
  fs.mkdirSync(path.join(tmp, 'op-gateway', 'scripts'), { recursive: true });
  for (const f of fs.readdirSync(SCRIPTS))
    fs.copyFileSync(path.join(SCRIPTS, f), path.join(tmp, 'op-gateway', 'scripts', f));
  for (const d of ['vaults', 'bin']) fs.mkdirSync(path.join(fake, d), { recursive: true });
  fs.mkdirSync(path.join(data, 'state'), { recursive: true });
  fs.mkdirSync(path.join(tmp, 'data', 'op-connect'), { recursive: true });
  fs.mkdirSync(path.join(tmp, 'bin'), { recursive: true });

  fs.writeFileSync(
    path.join(tmp, 'data', 'op-connect', 'connect.env'),
    "OP_ACCOUNT='example.1password.com'\nOP_CONNECT_ITEM='op://Example/op-connect'\n",
  );
  fs.writeFileSync(path.join(data, 'instance.env'), `INSTANCE='main'\nOP_GATEWAY_VAULTS='${V1},${V2}'\n`);
  writeStatus([V1, V2]);
  // A running gateway, started with op-gateway-main's proxy URL.
  fs.writeFileSync(path.join(data, 'proxy.env'), "OP_GATEWAY_PROXY_URL='http://x:agent-access@onecli:10255'\n", {
    mode: 0o600,
  });

  for (const [name, id] of Object.entries(VAULTS)) {
    for (const key of [name, id])
      fs.writeFileSync(path.join(fake, 'vaults', `${key}.json`), JSON.stringify({ id, name }));
  }
  fs.writeFileSync(
    path.join(fake, 'secrets.json'),
    JSON.stringify([{ id: 'old-secret', name: 'op-connect-token-main' }]),
  );
  fs.writeFileSync(
    path.join(fake, 'tokens.json'),
    JSON.stringify([
      { id: 'tok-old', name: 'op-gateway-main-20261001' },
      { id: 'tok-other', name: 'op-gateway-other-20261001' },
      // Another instance whose name starts with this one's: main-2 is not main.
      { id: 'tok-main-2', name: 'op-gateway-main-2-20261001' },
      // A second token minted the same day, renamed by hand with a suffix.
      { id: 'tok-old-same-day', name: 'op-gateway-main-20261001-2' },
    ]),
  );
  fs.writeFileSync(
    path.join(fake, 'agents.json'),
    JSON.stringify([{ id: 'agent-1', identifier: 'op-gateway-main', accessToken: 'agent-access' }]),
  );
  for (const [name, body] of [
    ['op', FAKE_OP],
    ['onecli', FAKE_ONECLI],
  ]) {
    fs.writeFileSync(path.join(fake, 'bin', name), body, { mode: 0o755 });
  }
  // bin/ncl in the temp tree stands in for the host: `list --vault` and `record-token`.
  fs.writeFileSync(
    path.join(tmp, 'bin', 'ncl'),
    '#!/usr/bin/env bash\necho "ncl $*" >> "$FAKE/calls.log"\ncat "$FAKE/ncl-out.json" 2>/dev/null || echo \'{"data":{"grants":[]}}\'\n',
    { mode: 0o755 },
  );
});

afterEach(() => fs.rmSync(tmp, { recursive: true, force: true }));

function setVaults(args: string[], env: Record<string, string> = {}) {
  const r = spawnSync(path.join(tmp, 'op-gateway', 'scripts', 'set-vaults.sh'), ['main', ...args], {
    encoding: 'utf8',
    env: { PATH: `${path.join(fake, 'bin')}:${process.env.PATH}`, HOME: tmp, FAKE: fake, ...env },
  });
  return { code: r.status, out: `${r.stdout}${r.stderr}${r.error ?? ''}` };
}

describe('set-vaults.sh add', () => {
  it("mints a token for the gateway-reported vaults plus the new one, swaps it in, and drops this instance's earlier token only", () => {
    const r = setVaults(['add', 'vault-three', '--server', 'my-connect']);
    expect(r.code, r.out).toBe(0);
    const log = calls();
    expect(log).toContain(`op connect vault grant --server my-connect --vault ${V3}`);
    expect(log).toMatch(
      new RegExp(
        `op connect token create op-gateway-main-\\d+ --server my-connect --vault ${V1},r --vault ${V2},r --vault ${V3},r --expires-in 90d`,
      ),
    );
    // New secret stored and attached before the old one is detached and deleted.
    expect(log.indexOf('onecli secrets create')).toBeLessThan(log.indexOf('onecli secrets delete --id old-secret'));
    expect(log).toMatch(/onecli agents grants attach-secret --id agent-1 --secret-id new-secret-\d+/);
    // The earlier token of this instance goes; another instance's stays.
    expect(log).toContain('op connect token delete tok-old --server my-connect');
    expect(log).toContain('op connect token delete tok-old-same-day --server my-connect');
    expect(log).not.toContain('tok-other');
    expect(log).not.toContain('tok-main-2');
    // What the token was minted for is recorded, by UUID, along with the server.
    expect(instanceEnv()).toContain(`OP_GATEWAY_VAULTS='${V1},${V2},${V3}'`);
    expect(instanceEnv()).toContain("OP_CONNECT_SERVER='my-connect'");
    expect(instanceEnv()).toContain("INSTANCE='main'");
  });

  it('starts from what the gateway reports, not from a stale instance.env', () => {
    writeStatus([V2]); // the token reads only V2, whatever instance.env says
    expect(setVaults(['add', 'vault-three', '--server', 's']).code).toBe(0);
    expect(calls()).toContain(`--vault ${V2},r --vault ${V3},r `);
    expect(calls()).not.toContain(`--vault ${V1},r`);
  });

  it('falls back to resolving instance.env when the gateway has not reported', () => {
    writeStatus(null);
    fs.writeFileSync(path.join(data, 'instance.env'), "INSTANCE='main'\nOP_GATEWAY_VAULTS='vault-one,vault-two'\n");
    expect(setVaults(['add', V3, '--server', 's']).code).toBe(0);
    expect(instanceEnv()).toContain(`OP_GATEWAY_VAULTS='${V1},${V2},${V3}'`);
  });

  it('remembers the server, so the next run needs no --server', () => {
    expect(setVaults(['add', 'vault-three', '--server', 'my-connect']).code).toBe(0);
    writeStatus([V1, V2, V3]); // the gateway reporting the new token
    const again = setVaults(['remove', 'vault-three'], { NANOCLAW_GRANTS_CHECKED: '1' });
    expect(again.code, again.out).toBe(0);
    expect(calls()).toContain('--server my-connect');
  });

  it('does nothing for a vault the token already reads', () => {
    const r = setVaults(['add', 'vault-two', '--server', 's']);
    expect(r.code).toBe(0);
    expect(r.out).toContain('already serves');
    expect(calls()).not.toContain('token create');
  });

  it('asks for --server when none is recorded', () => {
    const r = setVaults(['add', 'vault-three']);
    expect(r.code).not.toBe(0);
    expect(r.out).toContain('--server');
    expect(calls()).not.toContain('token create');
  });

  it('exits 78 and changes nothing when op has no session', () => {
    fs.writeFileSync(path.join(fake, 'signed-out'), '');
    const before = instanceEnv();
    const r = setVaults(['add', 'vault-three', '--server', 's']);
    expect(r.code).toBe(78);
    expect(r.out).toContain('eval $(op signin --account example.1password.com)');
    expect(r.out).toContain("op-gateway/scripts/set-vaults.sh main add 'vault-three' --server 's'");
    expect(calls()).not.toMatch(/token create|secrets create|vault grant/);
    expect(instanceEnv()).toBe(before);
  });

  it('stops on a vault the account does not have', () => {
    const r = setVaults(['add', 'no-such-vault', '--server', 's']);
    expect(r.code).not.toBe(0);
    expect(r.out).toContain("no vault 'no-such-vault'");
    expect(calls()).not.toMatch(/token create|secrets create/);
  });

  it('leaves the old token, the old secret and instance.env alone when the mint is refused', () => {
    fs.writeFileSync(path.join(fake, 'mint-fails'), '');
    const before = instanceEnv();
    const r = setVaults(['add', 'vault-three', '--server', 's']);
    expect(r.code).not.toBe(0);
    expect(r.out).toContain('op connect vault grant');
    expect(calls()).not.toMatch(/secrets create|secrets delete|token delete/);
    expect(instanceEnv()).toBe(before);
  });

  it('carries on when the server refuses a repeat grant, since the mint says whether it can really read the vault', () => {
    fs.writeFileSync(path.join(fake, 'grant-fails'), '');
    expect(setVaults(['add', 'vault-three', '--server', 's']).code).toBe(0);
  });

  it('refuses a vault that looks like an option', () => {
    const r = setVaults(['add', '--server=x']);
    expect(r.code).not.toBe(0);
    expect(calls()).toBe('');
  });
});

describe('set-vaults.sh remove', () => {
  it('mints a token without the vault and deletes the earlier one, so the vault is out of reach', () => {
    const r = setVaults(['remove', 'vault-two', '--server', 's']);
    expect(r.code, r.out).toBe(0);
    expect(calls()).toMatch(new RegExp(`token create \\S+ --server s --vault ${V1},r --expires-in 90d`));
    expect(calls()).not.toContain(`${V2},r`);
    expect(calls()).toContain('op connect token delete tok-old --server s');
    expect(instanceEnv()).toContain(`OP_GATEWAY_VAULTS='${V1}'`);
  });

  it('refuses while groups hold grants on the vault (asking ncl), and changes nothing', () => {
    fs.writeFileSync(path.join(fake, 'ncl-out.json'), JSON.stringify({ data: { grants: [{ id: 'gr-1' }] } }));
    const before = instanceEnv();
    const r = setVaults(['remove', 'vault-two', '--server', 's']);
    expect(r.code).not.toBe(0);
    expect(r.out).toContain('1 grant(s)');
    expect(calls()).toContain(`ncl op-gateway list --vault ${V2} --instance main --json`);
    expect(calls()).not.toMatch(/token create|secrets create/);
    expect(instanceEnv()).toBe(before);
  });

  it('does not ask ncl again when the host has already checked', () => {
    expect(setVaults(['remove', 'vault-two', '--server', 's'], { NANOCLAW_GRANTS_CHECKED: '1' }).code).toBe(0);
    expect(calls()).not.toContain('op-gateway list');
  });

  it('refuses a vault the token does not read, and the last vault', () => {
    expect(setVaults(['remove', 'vault-three', '--server', 's']).out).toContain('does not serve');
    writeStatus([V1]);
    const r = setVaults(['remove', 'vault-one', '--server', 's'], { NANOCLAW_GRANTS_CHECKED: '1' });
    expect(r.code).not.toBe(0);
    expect(r.out).toContain('only vault');
    expect(calls()).not.toMatch(/token create/);
  });
});

const proxyEnv = () => path.join(data, 'proxy.env');
const writeProxyEnv = (token: string) =>
  fs.writeFileSync(proxyEnv(), `OP_GATEWAY_PROXY_URL='http://x:${token}@onecli:10255'\n`, { mode: 0o600 });

describe('set-vaults.sh when the running gateway uses another OneCLI agent', () => {
  beforeEach(() => {
    // An install from before the agent was named op-gateway-<n>: the gateway runs as `op-gate`.
    fs.writeFileSync(
      path.join(fake, 'agents.json'),
      JSON.stringify([{ id: 'agent-legacy', identifier: 'op-gate', accessToken: 'legacy-access' }]),
    );
    writeProxyEnv('legacy-access');
  });

  it('exits 75 and says gateway-up.sh is needed, naming the agent the gateway still uses, without printing a token', () => {
    const r = setVaults(['add', 'vault-three', '--server', 's']);
    expect(r.code, r.out).toBe(75);
    expect(r.out).toContain('op-gateway/scripts/gateway-up.sh main');
    expect(r.out).toContain('op-gate');
    expect(r.out).not.toMatch(/within OP_GATEWAY_VAULT_INTERVAL/);
    expect(r.out).not.toMatch(/legacy-access|new-access|agent-access/);
    expect(fs.readFileSync(proxyEnv(), 'utf8')).toContain('new-access');
  });

  it('also exits 75 when no gateway was ever started for the instance', () => {
    fs.rmSync(proxyEnv());
    const r = setVaults(['add', 'vault-three', '--server', 's']);
    expect(r.code, r.out).toBe(75);
    expect(r.out).toContain('no gateway has been started');
    expect(r.out).toContain('op-gateway/scripts/gateway-up.sh main');
  });

  it('warns on remove that the vault stays readable until the gateway is recreated', () => {
    const r = setVaults(['remove', 'vault-two', '--server', 's'], { NANOCLAW_GRANTS_CHECKED: '1' });
    expect(r.code, r.out).toBe(75);
    expect(r.out).toMatch(/still read/i);
  });

  it('says nothing extra and exits 0 when the gateway already uses op-gateway-<n>', () => {
    fs.writeFileSync(
      path.join(fake, 'agents.json'),
      JSON.stringify([{ id: 'agent-1', identifier: 'op-gateway-main', accessToken: 'agent-access' }]),
    );
    writeProxyEnv('agent-access');
    const r = setVaults(['add', 'vault-three', '--server', 's']);
    expect(r.code, r.out).toBe(0);
    expect(r.out).not.toContain('gateway-up.sh');
  });
});

describe('connect-token.sh', () => {
  it('tells the operator to run gateway-up.sh when the proxy URL changed under a running gateway', () => {
    fs.writeFileSync(
      path.join(fake, 'agents.json'),
      JSON.stringify([{ id: 'agent-legacy', identifier: 'op-gate', accessToken: 'legacy-access' }]),
    );
    writeProxyEnv('legacy-access');
    const env = { PATH: `${path.join(fake, 'bin')}:${process.env.PATH}`, HOME: tmp, FAKE: fake };
    const out = execFileSync(path.join(tmp, 'op-gateway', 'scripts', 'connect-token.sh'), ['main', '--server', 'srv'], {
      env,
      encoding: 'utf8',
    });
    expect(out).toMatch(/still uses the OneCLI agent op-gate/);
    expect(out).not.toMatch(/legacy-access|new-access/);
  });

  it('still mints from instance.env with no new options, keeps earlier tokens, and does not rewrite instance.env', () => {
    const env = { PATH: `${path.join(fake, 'bin')}:${process.env.PATH}`, HOME: tmp, FAKE: fake };
    const before = instanceEnv();
    execFileSync(path.join(tmp, 'op-gateway', 'scripts', 'connect-token.sh'), ['main', '--server', 'srv'], { env });
    expect(calls()).toContain(`--vault ${V1},r --vault ${V2},r`);
    expect(calls()).not.toContain('token delete');
    // Only the server is added; the vault list is untouched.
    expect(instanceEnv().replace(/OP_CONNECT_SERVER='srv'\n/, '')).toBe(before);
  });
});
