/**
 * Keeps the op-gateway docs in step with the code: the agent instructions block
 * teaches only the shim's `op read`, and the runbook's debugging section names
 * every grant state and every audit result and reason op-gateway can emit.
 */
import { execFileSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { describe, expect, it } from 'vitest';

import { GRANT_STATES } from './store.js';

const root = path.resolve(__dirname, '../../../op-gateway');
const read = (f: string) => fs.readFileSync(path.join(root, f), 'utf8');

/** Every audit `result` and `reason` literal in op-gateway's Go source. */
function auditVocabulary(): { results: Set<string>; reasons: Set<string> } {
  const src = read('main.go');
  const results = new Set([...src.matchAll(/Result: "([a-z_]+)"/g)].map((m) => m[1]));
  const reasons = new Set([
    ...[...src.matchAll(/Reason: "([a-z_]+)"/g)].map((m) => m[1]),
    ...[...src.matchAll(/deny\("([a-z_]+)"/g)].map((m) => m[1]),
    ...[...src.matchAll(/reason = "([a-z_]+)"/g)].map((m) => m[1]),
  ]);
  return { results, reasons };
}

describe('agent instructions block', () => {
  const block = read('agent-instructions.md');

  it('teaches only the shim: no op run, op inject or the real op', () => {
    expect(block).not.toMatch(/op run|op inject|--no-masking|op item|op vault|op\.bin|OP_CONNECT/);
  });

  it('shows the op read pattern and the never-print rule', () => {
    expect(block).toMatch(/[A-Z_]+="\$\(op read [^)]*\)" /);
    expect(block).toMatch(/never/i);
    expect(block).toMatch(/echo/);
    expect(block).toMatch(/commit/);
  });

  it('treats "not granted" as a reason to request a grant', () => {
    expect(block).toContain('not granted');
    expect(block).toContain('ncl op-gateway grant');
  });

  it('is wrapped in markers so it can be removed again', () => {
    expect(block).toMatch(/<!-- BEGIN op-gateway -->[\s\S]*<!-- END op-gateway -->/);
  });
});

describe('runbook debugging section', () => {
  const runbook = read('RUNBOOK.md');
  const debugging = runbook.slice(runbook.indexOf('## Debugging'));

  it('has a debugging section', () => {
    expect(runbook).toContain('## Debugging');
  });

  it.each(GRANT_STATES)('explains grant state %s', (state) => {
    expect(debugging).toContain(`\`${state}\``);
  });

  it('explains every audit result and reason op-gateway emits', () => {
    const { results, reasons } = auditVocabulary();
    expect(results.size).toBeGreaterThanOrEqual(4);
    expect(reasons.size).toBeGreaterThanOrEqual(8);
    for (const word of [...results, ...reasons]) expect(debugging).toContain(`\`${word}\``);
  });

  it('notes that wider use needs publicly valid certificates', () => {
    expect(runbook).toMatch(/publicly valid\s+cert/i);
  });
});

describe('acceptance run', () => {
  const script = read('acceptance/run.sh');
  const readme = read('acceptance/README.md');
  const checks = [...script.matchAll(/^check (\S+) /gm)].map((m) => m[1]);

  it('parses as bash', () => {
    expect(execFileSync('bash', ['-n', path.join(root, 'acceptance/run.sh')]).toString()).toBe('');
  });

  it('never traces or prints a value', () => {
    expect(script).not.toMatch(/set -[a-z]*x|--no-masking|op inject/);
    // Values live in variables named val_*; they may only be compared or grepped for.
    for (const line of script.split('\n').filter((l) => /\$\{?val_/.test(l))) {
      expect(line).toMatch(
        /^\s*(val_\w+=|local val_|\w+=\$\{val_\w+[%#]|.*\[ -[zn] "\$val_|.*\[ "\$[a-z_]+" (=|!=) "\$\{?val_|.*\[ "\$\{val_\w+[%#][^"]*" (=|!=) "|.*printf '%s' "\$val_\w+" \| grep -F -q|.*grep -F -q -- "\$\{?val_|.*for val_)/,
      );
    }
  });

  // bash -n can't see a call to a function that doesn't exist; this catches it.
  it('only calls functions it defines, or known commands', () => {
    const defined = new Set([...script.matchAll(/^(\w+)\(\) \{/gm)].map((m) => m[1]));
    const known = new Set(
      (
        'awk case cat chmod continue curl date declare do docker done echo else esac eval exec exit fi for grep head if ' +
        'jq local mktemp pnpm printf read return rm seq set shift sleep tee test then trap true wc while'
      ).split(' '),
    );
    const called = new Set<string>();
    for (const raw of script.split('\n')) {
      const line = raw
        .replace(/^\s*#.*$/, '')
        .replace(/\s#\s.*$/, '')
        .replace(/'[^']*'/g, "''")
        .replace(/\w+="(?:[^"$]|\$(?!\())*"/g, '') // assignments of plain strings
        .replace(/"(?:[^"$\\]|\$(?!\())*"/g, '""') // plain strings, not ones holding $(…)
        .replace(/^\s*[^()\s]+(?: \| [^()\s]+)*\)/, ''); // case labels
      const segment =
        /(?:^\s*|&&\s*|\|\|\s*|\|\s*|;\s*|!\s+|\$\(\s*|\{\s+|\bthen\s+|\bdo\s+|\belse\s+|^\s*check \S+ "[^"]*" )([a-z_][\w-]*)(?=\s|$|\))/g;
      for (const m of line.matchAll(segment)) called.add(m[1]);
    }
    expect([...called].filter((w) => !defined.has(w) && !known.has(w))).toEqual([]);
  });

  it('deploy-test.sh parses as bash and never traces or prints a value', () => {
    expect(execFileSync('bash', ['-n', path.join(root, 'acceptance/deploy-test.sh')]).toString()).toBe('');
    const driver = read('acceptance/deploy-test.sh');
    expect(driver).not.toMatch(/set -[a-z]*x|--no-masking|op inject|op read/);
  });

  // The manifest is the only record of what a failed run left behind, so every
  // kind it records has to be undone by --cleanup. Adding a `record <kind>`
  // without teaching cleanup_run about it would strand those objects silently.
  it('deploy-test.sh cleans up every kind it records', () => {
    const driver = read('acceptance/deploy-test.sh');
    // Match a call anywhere on the line: several sit after a `;`, and an
    // earlier version of this test anchored to ^ and silently checked nothing.
    const recorded = new Set([...driver.matchAll(/\brecord (\w+) "/g)].map((m) => m[1]));
    expect(recorded.size).toBeGreaterThan(0);
    const cleanup = driver.slice(driver.indexOf('cleanup_run() {'), driver.indexOf('if [ "$mode" = list ]'));
    const skeleton = driver.match(/jq -n [^\n]*\n?[^\n]*'\{run:[^']*\}'/)?.[0] ?? '';
    for (const kind of recorded) {
      expect(cleanup, `cleanup_run must read .${kind}`).toContain(`.${kind}[]?`);
      expect(skeleton, `the manifest skeleton must declare ${kind}`).toContain(`${kind}:[]`);
    }
  });

  it('the acceptance README documents the driver and its recovery path', () => {
    for (const needle of ['deploy-test.sh', '--cleanup', '--list', '--skip-acceptance']) {
      expect(readme).toContain(needle);
    }
  });

  it('covers every acceptance criterion of ticket 12', () => {
    for (const id of ['isolation', 'revoke', 'rename', 'regrant', 'connect', 'unattached', 'audit', 'no-leak']) {
      expect(checks.some((c) => c.startsWith(id))).toBe(true);
    }
  });

  it('documents every check it runs', () => {
    expect(checks.length).toBeGreaterThan(10);
    for (const c of new Set(checks)) expect(readme).toContain(`\`${c}\``);
  });

  it('is linked from the runbook', () => {
    expect(read('RUNBOOK.md')).toContain('acceptance/README.md');
  });
});

describe('REMOVE.md', () => {
  const skill = path.resolve(__dirname, '../../../.claude/skills/add-1password');
  const md = (f: string) => fs.readFileSync(path.join(skill, f), 'utf8');

  it('removes every file the skill copies in', () => {
    const copied = [...md('SKILL.md').matchAll(/^payload\/\S+ -> (\S+)$/gm)].map((m) => m[1]);
    const rm = md('REMOVE.md').match(/^rm -rf ([\s\S]*?)\n```/m)?.[1] ?? '';
    const removed = rm.split(/[\s\\]+/).filter(Boolean);
    expect(copied.length).toBeGreaterThan(0);
    const missed = copied.filter((f) => !removed.some((r) => f === r || f.startsWith(`${r}/`)));
    expect(missed).toEqual([]);
  });
});

describe('trust boundaries doc', () => {
  const skills = path.resolve(__dirname, '../../../.claude/skills');
  const md = (f: string) => fs.readFileSync(path.join(skills, f), 'utf8');
  const doc = md('add-1password/references/trust-boundaries.md');

  it('is linked from both skills, ahead of any step', () => {
    for (const f of ['add-1password/SKILL.md', 'add-1password-instance/SKILL.md']) {
      const skill = md(f);
      const link = skill.indexOf('references/trust-boundaries.md)');
      expect(link, f).toBeGreaterThan(0);
      expect(link, f).toBeLessThan(skill.indexOf('\n## '));
    }
  });

  it('states the deviation from SECURITY.md §4', () => {
    expect(doc).toContain('docs/SECURITY.md');
    expect(doc).toMatch(/plaintext/);
  });

  it('only cites acceptance checks that exist', () => {
    const script = read('acceptance/run.sh');
    const checks = new Set([...script.matchAll(/^check (\S+) /gm)].map((m) => m[1]));
    const cited = [...doc.matchAll(/`([a-z]+(?:-[a-z0-9*]+)+)`/g)]
      .map((m) => m[1])
      .filter((c) => /^(control|pids|isolation|revoke|rename|regrant|connect|unattached|audit|no-leak)-/.test(c));
    expect(cited.length).toBeGreaterThan(10);
    for (const c of cited) {
      const re = new RegExp(`^${c.replace(/\*/g, '.*')}$`);
      const known = [...checks].some((k) => re.test(k));
      expect(known, c).toBe(true);
    }
  });
});

describe('ensure_ca in scripts/lib.sh', () => {
  const PEM = '-----BEGIN CERTIFICATE-----\nMIIfake\n-----END CERTIFICATE-----\n';

  /** Runs ensure_ca in a throwaway checkout with a fake `docker` on PATH. */
  function ensureCa(opts: { agent?: boolean; onecli?: boolean }) {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ensure-ca-'));
    fs.mkdirSync(path.join(tmp, 'op-gateway/scripts'), { recursive: true });
    fs.copyFileSync(path.join(root, 'scripts/lib.sh'), path.join(tmp, 'op-gateway/scripts/lib.sh'));
    const bin = path.join(tmp, 'bin');
    fs.mkdirSync(bin);
    fs.writeFileSync(
      path.join(bin, 'docker'),
      `#!/bin/bash
case "$1" in
  ps) ${opts.agent ? "echo ncl-agent-1" : ':'} ;;
  exec)
    c=$2; shift 2
    case "$c" in
      ncl-agent-1) [ "$*" = "cat /tmp/onecli-gateway-ca.pem" ] && printf '%s' "$PEM" ;;
      onecli) ${opts.onecli ? '' : 'exit 1;'} case "$1" in test) exit 0 ;; cat) printf '%s' "$PEM" ;; esac ;;
      *) exit 1 ;;
    esac ;;
esac
`,
      { mode: 0o755 },
    );
    const out = path.join(tmp, 'data/op-gateway-x/onecli-ca.pem');
    try {
      execFileSync('bash', ['-c', 'source "$1"; ensure_ca "$2"', '_', path.join(tmp, 'op-gateway/scripts/lib.sh'), out], {
        env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, PEM },
        stdio: 'pipe',
      });
      return { ok: true, pem: fs.readFileSync(out, 'utf8'), mode: fs.statSync(out).mode & 0o777, err: '' };
    } catch (e) {
      return { ok: false, pem: '', mode: 0, err: String((e as { stderr?: Buffer }).stderr ?? '') };
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }

  it('copies the CA from a running agent container', () => {
    const r = ensureCa({ agent: true, onecli: true });
    expect(r).toMatchObject({ ok: true, pem: PEM, mode: 0o644 });
  });

  it('falls back to the OneCLI container on an install with no agent yet', () => {
    const r = ensureCa({ agent: false, onecli: true });
    expect(r).toMatchObject({ ok: true, pem: PEM, mode: 0o644 });
  });

  it('says where to get the CA when neither is running', () => {
    const r = ensureCa({ agent: false, onecli: false });
    expect(r.ok).toBe(false);
    expect(r.err).toMatch(/pass --ca <pem>.*start OneCLI/);
  });
});
