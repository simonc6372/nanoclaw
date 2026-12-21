/**
 * Host-side management of OneCLI secrets and per-agent secret grants over the
 * REST API. The OneCLI agent identifier is always the agent group id.
 *
 * Secret values go only into the request body of a create; they are never
 * logged, never put on a command line, and scrubbed from any error text.
 */
import type { ProviderGrantOptions } from './onecli.js';

export interface GenericSecretInput {
  name: string;
  value: string;
  hostPattern: string;
  /** Header the gateway sets, e.g. `Authorization`. */
  headerName: string;
  /** Header value template containing `{value}`, e.g. `Bearer {value}`. */
  valueFormat: string;
}

export interface OneCliSecrets {
  /** Creates a generic, header-injected secret and returns its id. */
  createSecret(input: GenericSecretInput): Promise<string>;
  deleteSecret(secretId: string): Promise<void>;
  /** Grants a secret to the agent whose identifier is `agentIdentifier`. */
  attachSecret(agentIdentifier: string, secretId: string): Promise<void>;
  detachSecret(agentIdentifier: string, secretId: string): Promise<void>;
}

export type OneCliSecretsOptions = Pick<ProviderGrantOptions, 'baseUrl' | 'apiKey' | 'projectId' | 'fetchImpl'>;

export function createOneCliSecrets(opts: OneCliSecretsOptions): OneCliSecrets {
  const doFetch = opts.fetchImpl ?? fetch;
  const base = opts.baseUrl.replace(/\/+$/, '');
  const headers: Record<string, string> = {};
  if (opts.apiKey) headers.Authorization = `Bearer ${opts.apiKey}`;
  if (opts.projectId) headers['X-Project-Id'] = opts.projectId;

  const call = async (method: string, path: string, what: string, body?: unknown, scrub?: string) => {
    const res = await doFetch(`${base}${path}`, {
      method,
      headers: body ? { ...headers, 'Content-Type': 'application/json' } : headers,
      ...(body ? { body: JSON.stringify(body) } : {}),
      signal: AbortSignal.timeout(10_000),
      redirect: 'error',
    });
    if (!res.ok) throw new Error(`OneCLI: ${what} returned ${res.status}${await errorDetail(res, scrub)}`);
    return res;
  };

  const agentPath = async (identifier: string) => {
    const res = await call('GET', '/v1/agents', 'listing agents');
    const body = (await res.json()) as unknown;
    const rows = Array.isArray(body) ? body : (body as { data?: unknown }).data;
    if (!Array.isArray(rows)) throw new Error('OneCLI: GET /v1/agents did not return a list');
    const agent = (rows as Array<Record<string, unknown>>).find((a) => a.identifier === identifier);
    if (typeof agent?.id !== 'string') throw new Error(`OneCLI agent ${identifier} not found`);
    return `/v1/agents/${encodeURIComponent(agent.id)}`;
  };

  return {
    async createSecret(input) {
      if (!input.value) throw new Error(`OneCLI: refusing to create ${input.name} with an empty value`);
      const res = await call(
        'POST',
        '/v1/secrets',
        `creating secret ${input.name}`,
        {
          name: input.name,
          type: 'generic',
          valueSource: 'inline',
          value: input.value,
          hostPattern: input.hostPattern,
          injectionConfig: { headerName: input.headerName, valueFormat: input.valueFormat },
        },
        input.value,
      );
      // Read the id alone: the response may also carry a value preview.
      const result = (await res.json().catch(() => null)) as { id?: unknown } | null;
      if (typeof result?.id !== 'string' || !result.id) {
        throw new Error(
          `OneCLI: creating secret ${input.name} did not return a secret id; check OneCLI before retrying`,
        );
      }
      return result.id;
    },
    async deleteSecret(secretId) {
      await call('DELETE', `/v1/secrets/${encodeURIComponent(secretId)}`, `deleting secret ${secretId}`);
    },
    async attachSecret(identifier, secretId) {
      const path = `${await agentPath(identifier)}/grants/secrets/${encodeURIComponent(secretId)}`;
      await call('PUT', path, `attaching secret ${secretId} to ${identifier}`);
    },
    async detachSecret(identifier, secretId) {
      const path = `${await agentPath(identifier)}/grants/secrets/${encodeURIComponent(secretId)}`;
      await call('DELETE', path, `detaching secret ${secretId} from ${identifier}`);
    },
  };
}

/** OneCLI's error message, if any, with the secret value scrubbed out. */
async function errorDetail(res: Response, scrub?: string): Promise<string> {
  const body = (await res.json().catch(() => null)) as { error?: { message?: unknown } | string } | null;
  const raw = typeof body?.error === 'string' ? body.error : body?.error?.message;
  if (typeof raw !== 'string' || !raw) return '';
  const text = scrub ? raw.split(scrub).join('[redacted]') : raw;
  return `: ${text.slice(0, 300)}`;
}
