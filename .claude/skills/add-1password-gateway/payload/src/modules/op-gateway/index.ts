/**
 * 1Password gateway module (installed by /add-1password-gateway).
 *
 * Registers the module's central-DB migrations when the modules barrel loads.
 * The rest of the module is reached directly: `ncl op-gateway` is registered by
 * src/cli/resources/op-gateway.ts, and the host sweep imports ./sync.js.
 */
import './db/migrations.js';
