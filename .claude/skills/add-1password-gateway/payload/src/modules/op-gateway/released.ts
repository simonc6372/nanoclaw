/**
 * Cleans up after a deleted agent group. Core's `ncl groups delete` knows
 * nothing of op-gateway: the cascade drops the group's attachment and grants,
 * and a trigger records what they left outside the DB in op_gateway_released.
 * Each sweep, for every such record, in this order:
 *
 *   1. the instance policy is re-rendered (now without the group), so
 *      op-gateway rejects the bearer on its next reload;
 *   2. the OneCLI secret holding the bearer is deleted.
 *
 * The record goes once both are done. A failure leaves it for the next sweep
 * and sends the operator one notice naming what is left over. An instance that
 * is no longer registered has no policy to rewrite, so step 1 is skipped.
 */
import { notifyOperator } from '../approvals/operator-notice.js';
import { findInstance } from './instances.js';
import { oneCliSecrets } from './onecli.js';
import { renderPolicy } from './policy.js';
import {
  deleteReleased,
  listReleased,
  markReleasedNotified,
  markReleasedSecretDeleted,
  type Released,
} from './store.js';

/** Steps 1 and 2 for one record; returns what failed (empty when it is cleaned up). */
async function release(r: Released): Promise<string[]> {
  const failures: string[] = [];
  const instance = findInstance(r.instance_name);
  if (instance) {
    await renderPolicy(instance).catch((e: Error) => {
      failures.push(`its policy on op-gateway instance ${r.instance_name} could not be rewritten: ${e.message}`);
    });
  }
  if (!r.secret_deleted_at) {
    await oneCliSecrets()
      .deleteSecret(r.onecli_secret_id)
      .then(() => markReleasedSecretDeleted(r.onecli_secret_id, new Date().toISOString()))
      .catch(async (e: Error) => {
        // Already gone (deleted by hand): nothing left to do.
        if (/ returned 404\b/.test(e.message))
          return markReleasedSecretDeleted(r.onecli_secret_id, new Date().toISOString());
        failures.push(`its OneCLI bearer secret ${r.onecli_secret_id} could not be deleted: ${e.message}`);
      });
  }
  return failures;
}

/** Module-sweep duty: release every deleted group's leftovers. Throws only if the DB does. */
export async function sweepReleased(): Promise<void> {
  for (const r of await listReleased()) {
    const failures = await release(r);
    if (!failures.length) {
      await deleteReleased(r.onecli_secret_id);
      continue;
    }
    if (r.notified_at) continue;
    // Marked before sending, as with the other notices: lose one rather than repeat it.
    await markReleasedNotified(r.onecli_secret_id, new Date().toISOString());
    await notifyOperator(
      null,
      `op-gateway: agent group ${r.agent_group_id} was deleted, but ${failures.join('; and ')}. ` +
        `NanoClaw retries every few seconds; if it keeps failing, remove it by hand.`,
    );
  }
}
