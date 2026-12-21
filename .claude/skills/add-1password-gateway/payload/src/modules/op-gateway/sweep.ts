/**
 * The module's own timer. Every SWEEP_INTERVAL_MS it first cleans up after
 * deleted groups (./released.ts), so a deleted group's bearer stops working
 * within one interval, then copies each instance's status.json into the DB
 * (./sync.ts). Ticks never overlap, and nothing here throws into the host.
 */
import { log } from '../../log.js';
import { sweepReleased } from './released.js';
import { sweepOpGatewayStatus } from './sync.js';

export const SWEEP_INTERVAL_MS = 10_000;

export interface Sweep {
  /** Stops the timer and waits for a tick in progress. */
  stop(): Promise<void>;
}

/** One sweep: release deleted groups' leftovers, then sync status. Never throws. */
export async function sweepOnce(): Promise<void> {
  /* eslint-disable no-catch-all/no-catch-all -- a failing sweep is logged and retried next tick; it must not reach the host */
  try {
    await sweepReleased();
  } catch (err) {
    log.error('op-gateway sweep: releasing deleted groups failed', { err });
  }
  try {
    await sweepOpGatewayStatus();
  } catch (err) {
    log.error('op-gateway status sweep failed', { err });
  }
  /* eslint-enable no-catch-all/no-catch-all */
}

export function startSweep(opts: { signal?: AbortSignal; intervalMs?: number } = {}): Sweep {
  let running: Promise<void> | undefined;
  const tick = () => {
    if (running) return;
    running = sweepOnce().finally(() => {
      running = undefined;
    });
  };
  const timer = setInterval(tick, opts.intervalMs ?? SWEEP_INTERVAL_MS);
  timer.unref?.();
  const stop = async () => {
    clearInterval(timer);
    opts.signal?.removeEventListener('abort', onAbort);
    await running;
  };
  const onAbort = () => void stop();
  opts.signal?.addEventListener('abort', onAbort, { once: true });
  tick();
  return { stop };
}
