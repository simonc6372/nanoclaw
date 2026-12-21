/**
 * Operator notices: plain-text messages about an agent group sent to the
 * person who would approve a request for that group — scoped admin, then
 * global admin, then owner (with no group: global admin, then owner) — through their DM on whatever channel they use.
 *
 * Reuses the approvals routing (`pickApprover` + `pickApprovalDelivery`), so
 * notices and approval cards always reach the same person. Best-effort: a
 * notice that cannot be delivered is logged, never thrown.
 */
import { getDeliveryAdapter } from '../../delivery.js';
import { log } from '../../log.js';
import { pickApprovalDelivery, pickApprover } from './primitive.js';

export interface OperatorNoticeResult {
  delivered: boolean;
  /** The approver the notice was routed to, when one was reachable. */
  userId?: string;
}

export interface OperatorNoticeOptions {
  /** Prefer an approver on this channel type, as approvals prefer the request's origin channel. */
  originChannelType?: string;
}

export async function notifyOperator(
  agentGroupId: string | null,
  text: string,
  opts: OperatorNoticeOptions = {},
): Promise<OperatorNoticeResult> {
  let userId: string | undefined;
  /* eslint-disable no-catch-all/no-catch-all -- best-effort notice: a failed lookup or delivery is logged and reported, never thrown at the caller */
  try {
    const target = await pickApprovalDelivery(await pickApprover(agentGroupId), opts.originChannelType ?? '');
    const adapter = getDeliveryAdapter();
    if (!target || !adapter) {
      log.warn('Operator notice dropped: no reachable approver', { agentGroupId, hasAdapter: Boolean(adapter) });
      return { delivered: false };
    }
    userId = target.userId;
    const mg = target.messagingGroup;
    await adapter.deliver(
      mg.channel_type,
      mg.platform_id,
      null,
      'chat-sdk',
      JSON.stringify({ text }),
      undefined,
      mg.instance ?? undefined,
    );
    return { delivered: true, userId };
  } catch (err) {
    log.warn('Operator notice delivery failed', { agentGroupId, userId, err });
    return { delivered: false, userId };
  }
}
