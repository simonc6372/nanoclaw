/**
 * Reads an op-gateway instance's status file: the only channel from op-gateway back
 * to NanoClaw. op-gateway writes it, never NanoClaw. It reports whether the last
 * policy load succeeded and, per grant id, what op-gateway resolved the grant to.
 */
import fs from 'fs';
import path from 'path';

import type { OpGatewayInstance } from './instances.js';
import { GRANT_STATES, isPinned, type GrantResolution, type GrantState } from './store.js';

const STATES: ReadonlySet<string> = new Set(GRANT_STATES);
export const UUID_RE = /^[a-z0-9]{26}$/;

const str = (v: unknown): string | null => (typeof v === 'string' && v ? v : null);

export interface LoadStatus {
  ok: boolean;
  error: string | null;
  loaded_at: string | null;
}

export interface ReportedVault {
  id: string;
  name: string;
}

export interface InstanceStatus {
  /** null when op-gateway has not reported a load yet. */
  load: LoadStatus | null;
  grants: Map<string, GrantResolution>;
  /**
   * The vaults op-gateway's Connect token can read, as of its last successful
   * listing. null means it has not reported any, which is not the same as []
   * (a token that reads nothing).
   */
  vaults: ReportedVault[] | null;
}

/**
 * What op-gateway last published. A missing, partial or malformed file reads as
 * "nothing reported yet"; so does a grant entry in a pinned state without
 * valid UUIDs. A load failure op-gateway wrote before it knew its instance name
 * (an unreadable policy at startup) still counts: the file sits in this
 * instance's status directory.
 */
export function readStatus(instance: OpGatewayInstance): InstanceStatus {
  const out: InstanceStatus = { load: null, grants: new Map(), vaults: null };
  let body: unknown;
  try {
    body = JSON.parse(fs.readFileSync(path.join(instance.statusDir, 'status.json'), 'utf8'));
  } catch {
    return out;
  }
  const b = (body ?? {}) as {
    instance?: unknown;
    grants?: unknown;
    load?: unknown;
    loaded_at?: unknown;
    vaults?: unknown;
  };
  const named = b.instance === instance.name;
  const load = (b.load ?? null) as { ok?: unknown; error?: unknown } | null;
  if ((named || b.instance === '') && load && typeof load.ok === 'boolean') {
    out.load = { ok: load.ok, error: str(load.error), loaded_at: str(b.loaded_at) };
  }
  if (named && Array.isArray(b.vaults)) {
    out.vaults = b.vaults.flatMap((raw): ReportedVault[] => {
      const v = (raw ?? {}) as Record<string, unknown>;
      const id = str(v.id);
      return id && UUID_RE.test(id) ? [{ id, name: str(v.name) ?? '' }] : [];
    });
  }
  if (!named || typeof b.grants !== 'object' || b.grants === null) return out;
  for (const [id, raw] of Object.entries(b.grants as Record<string, unknown>)) {
    const e = (raw ?? {}) as Record<string, unknown>;
    if (typeof e.state !== 'string' || !STATES.has(e.state)) continue;
    const pinned = isPinned(e.state as GrantState);
    const vault_uuid = str(e.vault_uuid);
    const item_uuid = str(e.item_uuid);
    if (pinned && !(vault_uuid && item_uuid && UUID_RE.test(vault_uuid) && UUID_RE.test(item_uuid))) continue;
    out.grants.set(id, {
      state: e.state as GrantState,
      vault_uuid: pinned ? vault_uuid : null,
      item_uuid: pinned ? item_uuid : null,
      vault_name: str(e.vault_name),
      item_title: str(e.item_title),
    });
  }
  return out;
}
