/**
 * Renders an op-gateway instance's policy file from the central DB. The file is
 * the only channel from NanoClaw to op-gateway: op-gateway reads it, never writes
 * it, and NanoClaw rewrites it whole (temp file + rename) after every change.
 * It holds bearer hashes, never bearers.
 */
import fs from 'fs';
import path from 'path';

import type { OpGatewayInstance } from './instances.js';
import { isLive, listAttachments, listInstanceGrants } from './store.js';

/** UUIDs are null until known; op-gateway resolves and pins name grants itself. */
export interface PolicyGrant {
  id: string;
  ref: string;
  vault_uuid: string | null;
  item_uuid: string | null;
  field: string | null;
  /** The names the grant was resolved under; op-gateway reports drift from them. */
  vault_name?: string;
  item_title?: string;
}

export interface PolicyFile {
  version: 1;
  instance: string;
  groups: Record<string, { bearer_sha256: string; grants: PolicyGrant[] }>;
}

export async function buildPolicy(instance: OpGatewayInstance): Promise<PolicyFile> {
  const groups: PolicyFile['groups'] = {};
  for (const a of await listAttachments(instance.name)) {
    groups[a.agent_group_id] = { bearer_sha256: a.bearer_sha256, grants: [] };
  }
  // not_found and ambiguous grants stay out: they were never resolved.
  for (const g of await listInstanceGrants(instance.name)) {
    if (!isLive(g)) continue;
    groups[g.agent_group_id]?.grants.push({
      id: g.id,
      ref: g.ref,
      vault_uuid: g.vault_uuid,
      item_uuid: g.item_uuid,
      field: g.field,
      ...(g.vault_name ? { vault_name: g.vault_name } : {}),
      ...(g.item_title ? { item_title: g.item_title } : {}),
    });
  }
  return { version: 1, instance: instance.name, groups };
}

export async function renderPolicy(instance: OpGatewayInstance): Promise<void> {
  const policy = await buildPolicy(instance);
  fs.mkdirSync(instance.policyDir, { recursive: true });
  const target = path.join(instance.policyDir, 'policy.json');
  const tmp = `${target}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(policy, null, 2) + '\n', { mode: 0o644 });
  fs.chmodSync(tmp, 0o644);
  fs.renameSync(tmp, target);
}
