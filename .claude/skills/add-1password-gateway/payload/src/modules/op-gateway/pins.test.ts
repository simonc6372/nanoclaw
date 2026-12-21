/**
 * Every external image the 1Password gateway installs or runs is pinned to an
 * exact version and digest, recorded once in the skill's own versions.json.
 * Fails when a Dockerfile, compose file or documented command drifts from that
 * file, or names a floating tag (`latest`, a bare major, a major.minor).
 */
import fs from 'fs';
import path from 'path';
import { describe, expect, it } from 'vitest';

const repo = path.resolve(__dirname, '../../..');
const SKILL_DIR = '.claude/skills/add-1password-gateway';
const read = (f: string) => fs.readFileSync(path.join(repo, f), 'utf8');

/** Built locally by gateway.yaml from op-gateway/Dockerfile; never pulled. */
const LOCAL_IMAGES = new Set(['nanoclaw/op-gateway:local']);

const PINNED = /^docker\.io\/[a-z0-9-]+\/[a-z0-9-]+:\d+\.\d+\.\d+(-[a-z0-9.]+)?@sha256:[0-9a-f]{64}$/;

const pins: Record<string, string> = JSON.parse(read(`${SKILL_DIR}/versions.json`));
const imagePins = Object.entries(pins).filter(([k]) => k.endsWith('-image'));

/** Image references in the files the install copies or the skill tells an operator to run. */
function imageRefs(): Array<{ file: string; ref: string }> {
  const sources: Array<[string, RegExp]> = [
    ['op-gateway/Dockerfile', /^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)/gm],
    ['op-gateway/compose/connect.yaml', /^\s*image:\s*(\S+)/gm],
    ['op-gateway/compose/gateway.yaml', /^\s*image:\s*(\S+)/gm],
    ['op-gateway/RUNBOOK.md', /docker run (?:--?[a-z-]+(?:[ =][^-\s]\S*)? )*([a-z0-9./-]+:[^\s]+)/g],
    [`${SKILL_DIR}/SKILL.md`, /docker run (?:--?[a-z-]+(?:[ =][^-\s]\S*)? )*([a-z0-9./-]+:[^\s]+)/g],
  ];
  return sources.flatMap(([file, re]) => [...read(file).matchAll(re)].map((m) => ({ file, ref: m[1] })));
}

describe('versions.json', () => {
  it('pins every image to an exact version and a digest', () => {
    expect(imagePins.length).toBeGreaterThan(0);
    for (const [key, ref] of imagePins) expect(ref, key).toMatch(PINNED);
  });

  it('records the OneCLI gateway version the design was verified against, exactly', () => {
    expect(pins['onecli-gateway']).toMatch(/^\d+\.\d+\.\d+$/);
  });
});

describe('image references', () => {
  const refs = imageRefs();

  it('finds the images it is meant to check', () => {
    expect(refs.map((r) => r.file)).toEqual(
      expect.arrayContaining(['op-gateway/Dockerfile', 'op-gateway/compose/connect.yaml', `${SKILL_DIR}/SKILL.md`]),
    );
  });

  it('uses only pins from versions.json (or the locally built image)', () => {
    const allowed = new Set(imagePins.map(([, ref]) => ref));
    for (const { file, ref } of refs) {
      if (LOCAL_IMAGES.has(ref)) continue;
      expect(allowed.has(ref), `${file}: ${ref} is not a versions.json pin`).toBe(true);
    }
  });

  it('every pin is used somewhere', () => {
    const used = new Set(refs.map((r) => r.ref));
    for (const [key, ref] of imagePins) expect(used.has(ref), `${key} unused`).toBe(true);
  });
});

describe('the floating-tag check', () => {
  it.each([
    'docker.io/1password/op:2',
    'docker.io/1password/op:latest',
    'docker.io/library/golang:1.26-alpine',
    'docker.io/1password/connect-api:1.8.4',
  ])('rejects %s', (ref) => {
    expect(ref).not.toMatch(PINNED);
  });
});
