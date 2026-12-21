/**
 * The migration off per-group vaults (ticket 13): swap-instructions.sh replaces
 * a group's old `op-references` block with the op-gateway block, file in, file out.
 */
import { execFileSync, spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { afterEach, describe, expect, it } from 'vitest';

const root = path.resolve(__dirname, '../../../op-gateway');
const swap = path.join(root, 'migrate/swap-instructions.sh');
const block = fs.readFileSync(path.join(root, 'agent-instructions.md'), 'utf8').trimEnd();

const OLD = [
  '<!-- BEGIN op-references (installed by 2-wire-group.md 2.5; remove on teardown) -->',
  '## 1Password references (`op://…`)',
  '',
  'This group has its own 1Password vault. The CLI is at `/workspace/extra/op-bin/op`.',
  '<!-- END op-references -->',
].join('\n');

let dir: string;
afterEach(() => dir && fs.rmSync(dir, { recursive: true, force: true }));

function file(content: string): string {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'swap-'));
  const f = path.join(dir, 'instructions.prepend.md');
  fs.writeFileSync(f, content);
  return f;
}
const run = (f: string) => spawnSync('bash', [swap, f], { encoding: 'utf8' });

describe('swap-instructions.sh', () => {
  it('replaces the op-references block and keeps everything around it', () => {
    const f = file(`# Persona\n\nbefore\n\n${OLD}\n\n## After\n\nafter\n`);
    const r = run(f);
    expect(r.status).toBe(0);
    expect(fs.readFileSync(f, 'utf8')).toBe(`# Persona\n\nbefore\n\n${block}\n\n## After\n\nafter\n`);
  });

  it('is idempotent: a second run leaves the file as the first run did', () => {
    const f = file(`top\n\n${OLD}\n\nbottom\n`);
    run(f);
    const once = fs.readFileSync(f, 'utf8');
    expect(run(f).status).toBe(0);
    expect(fs.readFileSync(f, 'utf8')).toBe(once);
  });

  it('refreshes an outdated op-gateway block in place', () => {
    const f = file(`top\n\n<!-- BEGIN op-gateway -->\nold text\n<!-- END op-gateway -->\n\nbottom\n`);
    expect(run(f).status).toBe(0);
    expect(fs.readFileSync(f, 'utf8')).toBe(`top\n\n${block}\n\nbottom\n`);
  });

  it('appends the block when there is none', () => {
    const f = file('top\n');
    expect(run(f).status).toBe(0);
    expect(fs.readFileSync(f, 'utf8')).toBe(`top\n\n${block}\n`);
  });

  it('refuses an unterminated block and leaves the file unchanged', () => {
    const content = `top\n<!-- BEGIN op-references -->\nno end\n`;
    const f = file(content);
    const r = run(f);
    expect(r.status).not.toBe(0);
    expect(r.stderr).toMatch(/END/);
    expect(fs.readFileSync(f, 'utf8')).toBe(content);
  });

  it('refuses an old block closed by an op-gateway END marker', () => {
    const content = `top\n<!-- BEGIN op-references -->\nx\n<!-- END op-gateway -->\nkeep\n`;
    const f = file(content);
    expect(run(f).status).not.toBe(0);
    expect(fs.readFileSync(f, 'utf8')).toBe(content);
  });

  it('refuses a file with both blocks, so nothing is silently dropped', () => {
    const content = `${OLD}\n\n<!-- BEGIN op-gateway -->\nx\n<!-- END op-gateway -->\n`;
    const f = file(content);
    expect(run(f).status).not.toBe(0);
    expect(fs.readFileSync(f, 'utf8')).toBe(content);
  });

  it('parses as bash', () => {
    expect(execFileSync('bash', ['-n', swap]).toString()).toBe('');
  });
});

describe('migrate.sh', () => {
  const script = fs.readFileSync(path.join(root, 'migrate/migrate.sh'), 'utf8');
  const readme = fs.readFileSync(path.join(root, 'migrate/README.md'), 'utf8');
  // Check ids, with the per-group suffix ("-$s", "-from-…") cut off.
  const checks = [...script.matchAll(/^\s*(?:\w+\) |.*\|\| )?check "?([a-z]+(?:-[a-z]+)*?)(?:-\$[^ ]*|")? /gm)].map(
    (m) => m[1],
  );

  it('parses as bash', () => {
    expect(execFileSync('bash', ['-n', path.join(root, 'migrate/migrate.sh')]).toString()).toBe('');
  });

  it('never traces or prints a value', () => {
    expect(script).not.toMatch(/set -[a-z]*x|--no-masking|op inject/);
    for (const line of script.split('\n').filter((l) => /\$\{?val_/.test(l))) {
      expect(line).toMatch(
        /^\s*(local .*val_|val_\w+=|.*\[ -[zn] "\$val_\w+" \]( && \[ "\$val_\w+" = "\$val_\w+" \])?)/,
      );
    }
  });

  it('never revokes, deletes or unmounts: retiring stays a manual step', () => {
    const code = script.replace(/^\s*#.*$/gm, '').replace('trap \'rm -rf "$WORK"\' EXIT', '');
    expect(code).not.toMatch(
      /secrets (revoke|detach)|token delete|item delete|remove-mount|onecli secrets (delete|detach|update)|\brm -/,
    );
  });

  it('checks every ticket 13 criterion it can observe', () => {
    for (const id of [
      'reads-own',
      'isolated',
      'no-connect-direct',
      'no-connect-token',
      'token-revoked',
      'secret-deleted',
      'no-real-op',
      'instructions',
    ]) {
      expect(checks).toContain(id);
    }
  });

  it('documents every check it runs', () => {
    expect(checks.length).toBeGreaterThan(8);
    for (const c of new Set(checks)) expect(readme).toContain(`\`${c}`);
  });

  it('is linked from the runbook', () => {
    expect(fs.readFileSync(path.join(root, 'RUNBOOK.md'), 'utf8')).toContain('migrate/README.md');
  });
});
