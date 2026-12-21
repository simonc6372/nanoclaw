/**
 * The OneCLI secrets client op-gateway wiring uses, configured from the same
 * ONECLI_URL / ONECLI_API_KEY settings as the OneCLI gateway provider. Tests
 * replace the transport with {@link setOneCliFetchForTests}.
 */
import { readEnvFile } from '../../env.js';
import { createOneCliSecrets, type OneCliSecrets } from '../../gateway-providers/onecli-secrets.js';

let testFetch: typeof fetch | undefined;

export function setOneCliFetchForTests(fetchImpl: typeof fetch | undefined): void {
  testFetch = fetchImpl;
}

export function oneCliSecrets(): OneCliSecrets {
  const env = readEnvFile(['ONECLI_URL', 'ONECLI_API_KEY']);
  return createOneCliSecrets({
    baseUrl: process.env.ONECLI_URL || env.ONECLI_URL || 'https://api.onecli.sh',
    apiKey: process.env.ONECLI_API_KEY || env.ONECLI_API_KEY,
    projectId: process.env.ONECLI_PROJECT_ID,
    fetchImpl: testFetch,
  });
}
