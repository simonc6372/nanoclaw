/** The module timer: runs at once and then every interval, never overlaps, never throws, stops cleanly. */
import { afterEach, describe, expect, it, vi } from 'vitest';

const calls: string[] = [];
let releasedImpl: () => Promise<void> = async () => {};
vi.mock('./released.js', () => ({
  sweepReleased: () => {
    calls.push('released');
    return releasedImpl();
  },
}));
vi.mock('./sync.js', () => ({
  sweepOpGatewayStatus: async () => {
    calls.push('status');
  },
}));

import { startSweep, sweepOnce } from './sweep.js';

afterEach(() => {
  calls.length = 0;
  releasedImpl = async () => {};
});

const flush = () => new Promise((r) => setTimeout(r, 0));

describe('op-gateway module sweep', () => {
  it('releases deleted groups before syncing status, and a failure in one does not stop the other', async () => {
    releasedImpl = async () => {
      throw new Error('db gone');
    };
    await expect(sweepOnce()).resolves.toBeUndefined();
    expect(calls).toEqual(['released', 'status']);
  });

  it('runs at once, then every interval, without overlapping ticks', async () => {
    let finish!: () => void;
    releasedImpl = () => new Promise<void>((r) => (finish = r));
    const sweep = startSweep({ intervalMs: 5 });
    await new Promise((r) => setTimeout(r, 30));
    expect(calls).toEqual(['released']); // the first tick is still running
    finish();
    releasedImpl = async () => {};
    await new Promise((r) => setTimeout(r, 30));
    expect(calls.filter((c) => c === 'released').length).toBeGreaterThan(1);
    await sweep.stop();
  });

  it('stops when the host aborts its start signal', async () => {
    const abort = new AbortController();
    startSweep({ intervalMs: 5, signal: abort.signal });
    await flush();
    abort.abort();
    await flush();
    const n = calls.length;
    await new Promise((r) => setTimeout(r, 30));
    expect(calls.length).toBe(n);
  });
});
