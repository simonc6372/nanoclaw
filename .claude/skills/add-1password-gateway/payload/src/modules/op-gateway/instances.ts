/**
 * The op-gateway instance registry: which op-gateway services NanoClaw renders
 * policy files for. Operators edit OP_GATEWAY_INSTANCES_PATH by hand; NanoClaw
 * never starts or stops op-gateway itself.
 *
 *   { "instances": [ { "name": "main", "hostname": "op-gateway", "vaults": ["<uuid>", "<name>"],
 *                      "policyDir": "...", "statusDir": "...", "shimDir": "..." } ] }
 *
 * `vaults` lists the vaults the instance's Connect token can read, by UUID,
 * name, or both (a grant names its vault one way or the other). `statusDir`
 * defaults to `policyDir`. `shimDir` holds the agent-side `op` shim and is
 * mounted read-only into attached groups.
 */
import fs from 'fs';
import path from 'path';

import { OP_GATEWAY_INSTANCES_PATH } from '../../config.js';

export interface OpGatewayInstance {
  name: string;
  hostname: string;
  vaults: string[];
  policyDir: string;
  statusDir: string;
  shimDir: string;
}

const NAME_RE = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const HOST_RE = /^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$/i;

export function loadInstances(): OpGatewayInstance[] {
  let raw: string;
  try {
    raw = fs.readFileSync(OP_GATEWAY_INSTANCES_PATH, 'utf8');
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return [];
    throw e;
  }
  const parsed = JSON.parse(raw) as { instances?: unknown };
  if (!Array.isArray(parsed.instances)) throw new Error(`${OP_GATEWAY_INSTANCES_PATH}: "instances" must be a list`);
  return parsed.instances.map((entry, i) => validate(entry, i));
}

function validate(entry: unknown, i: number): OpGatewayInstance {
  const where = `${OP_GATEWAY_INSTANCES_PATH}: instances[${i}]`;
  const e = (entry ?? {}) as Record<string, unknown>;
  const str = (key: string): string => {
    const v = e[key];
    if (typeof v !== 'string' || v === '') throw new Error(`${where}.${key} must be a non-empty string`);
    return v;
  };
  const absDir = (key: string, value: string): string => {
    if (!path.isAbsolute(value)) throw new Error(`${where}.${key} must be an absolute path`);
    return value;
  };
  const name = str('name');
  if (!NAME_RE.test(name)) throw new Error(`${where}.name must match ${NAME_RE}`);
  const hostname = str('hostname');
  if (!HOST_RE.test(hostname)) throw new Error(`${where}.hostname is not a hostname`);
  if (!Array.isArray(e.vaults) || !e.vaults.every((v) => typeof v === 'string' && v !== '')) {
    throw new Error(`${where}.vaults must be a list of vault UUIDs or names`);
  }
  const policyDir = absDir('policyDir', str('policyDir'));
  const statusDir = e.statusDir === undefined ? policyDir : absDir('statusDir', str('statusDir'));
  return {
    name,
    hostname,
    vaults: e.vaults as string[],
    policyDir,
    statusDir,
    shimDir: absDir('shimDir', str('shimDir')),
  };
}

/** The registered instance called `name`, or undefined. */
export function findInstance(name: string): OpGatewayInstance | undefined {
  return loadInstances().find((i) => i.name === name);
}

export function getInstance(name: string): OpGatewayInstance {
  const found = findInstance(name);
  if (!found) throw new Error(`unknown op-gateway instance: ${name} (registered in ${OP_GATEWAY_INSTANCES_PATH})`);
  return found;
}

/**
 * Drops the instance called `name` from the registry file, keeping every
 * other entry exactly as written. The file is replaced atomically (temp file
 * and rename) with its permissions preserved.
 */
export function removeInstance(name: string): void {
  getInstance(name); // validates the registry and the name
  const raw = fs.readFileSync(OP_GATEWAY_INSTANCES_PATH, 'utf8');
  const parsed = JSON.parse(raw) as { instances: Array<{ name?: unknown }> };
  parsed.instances = parsed.instances.filter((e) => e?.name !== name);
  const mode = fs.statSync(OP_GATEWAY_INSTANCES_PATH).mode & 0o777;
  const tmp = `${OP_GATEWAY_INSTANCES_PATH}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(parsed, null, 2) + '\n', { mode });
  fs.chmodSync(tmp, mode); // writeFileSync's mode is filtered by the umask
  fs.renameSync(tmp, OP_GATEWAY_INSTANCES_PATH);
}
