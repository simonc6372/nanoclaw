/**
 * op-gateway module: per-group 1Password item grants (installed by /add-1password).
 *
 * Loading it registers the module's central-DB migrations and its sweep. The
 * `ncl op-gateway` resource is registered by src/cli/resources/op-gateway.ts.
 */
import './db/migrations.js';
import { onHostShutdown, onHostStart } from '../../host-lifecycle.js';
import { startSweep, type Sweep } from './sweep.js';

let sweep: Sweep | undefined;

onHostStart(({ signal }) => {
  sweep = startSweep({ signal });
});

onHostShutdown(async () => {
  await sweep?.stop();
  sweep = undefined;
});
