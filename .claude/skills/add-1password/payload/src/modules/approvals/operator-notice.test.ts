/**
 * The operator notifier: a plain-text notice about an agent group, routed to
 * the person an approval for that group would reach, on their channel.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { ChannelAdapter } from '../../channels/adapter.js';
import {
  initChannelAdapters,
  registerChannelAdapter,
  teardownChannelAdapters,
} from '../../channels/channel-registry.js';
import { closeDb, createAgentGroup, initTestDb, runMigrations } from '../../db/index.js';
import { setDeliveryAdapter, type ChannelDeliveryAdapter } from '../../delivery.js';
import { log } from '../../log.js';
import { createUser } from '../permissions/db/users.js';
import { grantRole } from '../permissions/db/user-roles.js';
import { notifyOperator } from './operator-notice.js';

type Delivered = Parameters<ChannelDeliveryAdapter['deliver']>;
const now = () => new Date().toISOString();

let delivered: Delivered[];
let failDelivery = false;

beforeEach(async () => {
  await runMigrations(await initTestDb());
  delivered = [];
  failDelivery = false;
  setDeliveryAdapter({
    deliver: async (...args) => {
      if (failDelivery) throw new Error('platform down');
      delivered.push(args);
      return 'msg-1';
    },
  });
  await createAgentGroup({ id: 'ag-1', name: 'AG1', folder: 'ag-1', agent_provider: null, created_at: now() });
});

afterEach(async () => {
  vi.restoreAllMocks();
  await teardownChannelAdapters();
  await closeDb();
});

async function mountChannel(channelType: string): Promise<void> {
  const adapter: ChannelAdapter = {
    name: channelType,
    channelType,
    instance: channelType,
    supportsThreads: false,
    async setup() {},
    async teardown() {},
    isConnected: () => true,
    async deliver() {
      return undefined;
    },
    async setTyping() {},
    openDM: async (handle: string) => `dm-${handle}`,
  };
  registerChannelAdapter(channelType, { factory: () => adapter });
  await initChannelAdapters(() => ({
    conversations: [],
    onInbound: () => {},
    onInboundEvent: () => {},
    onMetadata: () => {},
    onAction: () => {},
  }));
}

async function role(userId: string, r: 'owner' | 'admin', agentGroupId: string | null = null): Promise<void> {
  await createUser({ id: userId, kind: userId.split(':')[0], display_name: null, created_at: now() });
  await grantRole({ user_id: userId, role: r, agent_group_id: agentGroupId, granted_by: null, granted_at: now() });
}

describe('notifyOperator', () => {
  it("delivers the text to the group's scoped admin in preference to the owner", async () => {
    await mountChannel('discord');
    await role('discord:owner', 'owner');
    await role('discord:scoped', 'admin', 'ag-1');

    const result = await notifyOperator('ag-1', 'op-gateway: item renamed');

    expect(result).toEqual({ delivered: true, userId: 'discord:scoped' });
    expect(delivered).toHaveLength(1);
    const [channelType, platformId, threadId, kind, content] = delivered[0];
    expect([channelType, platformId, threadId, kind]).toEqual(['discord', 'dm-scoped', null, 'chat-sdk']);
    expect(JSON.parse(content)).toEqual({ text: 'op-gateway: item renamed' });
  });

  it('falls back to the owner on any channel type the delivery adapter supports', async () => {
    await mountChannel('telegram');
    await role('telegram:42', 'owner');

    const result = await notifyOperator('ag-1', 'hello');

    expect(result.delivered).toBe(true);
    expect(delivered[0].slice(0, 2)).toEqual(['telegram', 'dm-42']);
  });

  it('logs a warning and does not throw when nobody can be reached', async () => {
    const warn = vi.spyOn(log, 'warn').mockImplementation(() => {});
    await expect(notifyOperator('ag-1', 'hello')).resolves.toEqual({ delivered: false });
    expect(delivered).toEqual([]);
    expect(warn).toHaveBeenCalledWith(expect.stringMatching(/no reachable approver/), expect.anything());
  });

  it('logs a warning and does not throw when delivery fails', async () => {
    await mountChannel('discord');
    await role('discord:owner', 'owner');
    failDelivery = true;
    const warn = vi.spyOn(log, 'warn').mockImplementation(() => {});
    await expect(notifyOperator('ag-1', 'hello')).resolves.toEqual({ delivered: false, userId: 'discord:owner' });
    expect(warn).toHaveBeenCalledWith(expect.stringMatching(/delivery failed/), expect.anything());
  });
});
