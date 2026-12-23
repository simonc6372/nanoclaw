/**
 * Which vaults an op-gateway instance serves, and how to change that.
 *
 * An instance serves exactly the vaults its Connect token can read. The token is
 * the source of truth and op-gateway reports its vaults in the status file, so
 * NanoClaw asks rather than keeping a list that can drift from the token. Changing
 * the set means minting a replacement token, which needs the operator's signed-in
 * `op` session; set-vaults.sh does it (op-gateway/scripts) and the host runs that
 * script for `ncl op-gateway add-vault|remove-vault`.
 */
import { execFile } from 'child_process';
import path from 'path';

import type { OpGatewayInstance } from './instances.js';
import { readStatus, type InstanceStatus, type ReportedVault } from './status.js';

/** set-vaults.sh exits with this when `op` has no session, having changed nothing. */
export const EXIT_NO_OP_SESSION = 78;
/**
 * set-vaults.sh swapped the token in, but had to write a new proxy.env: the running
 * gateway still uses its earlier OneCLI agent until gateway-up.sh recreates it.
 */
export const EXIT_RESTART_NEEDED = 75;

export interface ServedVaults {
  /**
   * token: the gateway reported what its token can read (authoritative).
   * registry: the gateway has not reported; the registry's older hand-kept list.
   * none: neither, so nothing can be said about the instance's vaults.
   */
  source: 'token' | 'registry' | 'none';
  vaults: ReportedVault[];
}

export function servedVaults(instance: OpGatewayInstance, status: InstanceStatus = readStatus(instance)): ServedVaults {
  if (status.vaults) return { source: 'token', vaults: status.vaults };
  if (instance.vaults.length) {
    // The legacy list names vaults by UUID or name; show each as typed.
    return { source: 'registry', vaults: instance.vaults.map((v) => ({ id: v, name: v })) };
  }
  return { source: 'none', vaults: [] };
}

/** Whether `typed` (a UUID or a name, as a grant or an operator writes it) names `vault`. */
export function vaultMatches(vault: ReportedVault, typed: string): boolean {
  return typed === vault.id || (vault.name !== '' && typed === vault.name);
}

/** The served vault `typed` names, if any. */
export function findServedVault(served: ServedVaults, typed: string): ReportedVault | undefined {
  return served.vaults.find((v) => vaultMatches(v, typed));
}

/**
 * A vault argument becomes a command-line argument for set-vaults.sh, which
 * resolves it to the vault's UUID; only UUIDs are stored. So any name that cannot
 * be read as an option or hide control characters is fine.
 */
export function checkVaultArg(v: unknown): string {
  if (typeof v !== 'string' || !v) throw new Error('a vault name or UUID is required');
  // eslint-disable-next-line no-control-regex -- rejecting control characters is the point
  if (v.length > 200 || v.startsWith('-') || /[\x00-\x1f\x7f]/.test(v)) {
    throw new Error(`invalid vault ${JSON.stringify(v)}: use the vault's name or UUID (op vault list)`);
  }
  return v;
}

export interface SetVaultsRun {
  instance: string;
  action: 'add' | 'remove';
  vault: string;
  server?: string;
}

export interface SetVaultsResult {
  code: number;
  /** The script's own words: progress lines and any error. They hold no secret. */
  output: string;
}

export type SetVaultsRunner = (run: SetVaultsRun) => Promise<SetVaultsResult>;

const SCRIPT_TIMEOUT_MS = 180_000;

/** The command an operator runs from a shell where `op` is signed in. */
export function shellCommand(run: SetVaultsRun): string {
  const q = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;
  return `op-gateway/scripts/set-vaults.sh ${run.instance} ${run.action} ${q(run.vault)}${run.server ? ` --server ${q(run.server)}` : ''}`;
}

const realRunner: SetVaultsRunner = (run) =>
  new Promise((resolve, reject) => {
    const args = [run.instance, run.action, run.vault, ...(run.server ? ['--server', run.server] : [])];
    const script = path.resolve(process.cwd(), 'op-gateway', 'scripts', 'set-vaults.sh');
    execFile(
      script,
      args,
      {
        cwd: process.cwd(),
        timeout: SCRIPT_TIMEOUT_MS,
        maxBuffer: 1 << 20,
        // remove has already checked the instance's grants; the script need not ask ncl again.
        env: { ...process.env, ...(run.action === 'remove' ? { NANOCLAW_GRANTS_CHECKED: '1' } : {}) },
      },
      (err, stdout, stderr) => {
        const output = `${stdout}${stderr}`.trim();
        if (!err) return resolve({ code: 0, output });
        const code = (err as NodeJS.ErrnoException & { code?: unknown }).code;
        if (typeof code === 'number') return resolve({ code, output });
        reject(err);
      },
    );
  });

let runner: SetVaultsRunner = realRunner;

/** Replaces the script runner; undefined restores the real one. */
export function setVaultsRunnerForTests(r: SetVaultsRunner | undefined): void {
  runner = r ?? realRunner;
}

export function runSetVaults(run: SetVaultsRun): Promise<SetVaultsResult> {
  return runner(run);
}

/** How long add-vault / remove-vault wait for the gateway to report the new set. */
export function vaultWaitMs(): number {
  const n = Number(process.env.OP_GATEWAY_VAULT_WAIT_MS ?? 30_000);
  return Number.isFinite(n) && n >= 0 ? n : 30_000;
}
