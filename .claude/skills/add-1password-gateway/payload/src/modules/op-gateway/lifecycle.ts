/**
 * What has to happen after a group's op-gateway attachment rows are gone — on
 * `ncl op-gateway detach`. (`ncl groups delete` is handled by the cascade and
 * the module sweep in released.ts.)
 *
 * The caller deletes the attachment and grant rows first. Then, in this order:
 *
 *   1. the instance policy is re-rendered without the group, so op-gateway
 *      rejects its bearer on its next reload (it polls every second);
 *   2. the OneCLI secret holding the bearer is detached and deleted.
 *
 * Access ends at step 1, before any network call can fail. If the policy
 * cannot be rewritten, step 2 still runs, so the agent loses the bearer even
 * though op-gateway may still accept it. Nothing here throws: every failure comes
 * back as a warning naming what is left over, for the operator to remove.
 */
import { findInstance } from './instances.js';
import { oneCliSecrets } from './onecli.js';
import { renderPolicy } from './policy.js';
import type { Attachment } from './store.js';

export const unregisteredWarning = (name: string) =>
  `op-gateway instance ${name} is no longer registered; its policy file was not rewritten`;

/** Steps 1 and 2 above; returns warnings (empty when everything was cleaned up). */
export async function releaseAttachment(a: Attachment): Promise<string[]> {
  const warnings: string[] = [];
  const instance = findInstance(a.instance_name);
  if (!instance) warnings.push(unregisteredWarning(a.instance_name));
  else {
    await renderPolicy(instance).catch((e: Error) => {
      warnings.push(
        `could not rewrite op-gateway instance ${a.instance_name}'s policy, so it may still accept ${a.agent_group_id}'s bearer; ` +
          `fix the policy directory and run any ncl op-gateway command for the instance to rewrite it: ${e.message}`,
      );
    });
  }
  warnings.push(...(await removeOneCliSecret(a.agent_group_id, a.onecli_secret_id)));
  return warnings;
}

/** Detaches a bearer secret from its group and deletes it; returns warnings, never throws. */
async function removeOneCliSecret(groupId: string, secretId: string): Promise<string[]> {
  const warnings: string[] = [];
  const onecli = oneCliSecrets();
  await onecli.detachSecret(groupId, secretId).catch((e: Error) => {
    warnings.push(`could not detach OneCLI secret ${secretId} from ${groupId}: ${e.message}`);
  });
  await onecli.deleteSecret(secretId).catch((e: Error) => {
    warnings.push(`could not delete OneCLI secret ${secretId}; remove it by hand: ${e.message}`);
  });
  return warnings;
}
