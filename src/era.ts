// A 2026-07-28 client sends no `initialize`: each request carries its protocol
// version, capabilities and client in `_meta`, and the server also wants the
// version, the method and the name it acts on as headers (SEP-2243). The SDK's
// transport sets the version header only from an `initialize` answer, so a
// request relayed as it is would be refused, and Claude Desktop, finding its
// `server/discover` probe refused, speaks the earlier protocol instead.
import type { FetchLike } from '@modelcontextprotocol/sdk/shared/transport.js';

export const PROTOCOL_VERSION_KEY = 'io.modelcontextprotocol/protocolVersion';
const CLIENT_CAPABILITIES_KEY = 'io.modelcontextprotocol/clientCapabilities';
const CLIENT_INFO_KEY = 'io.modelcontextprotocol/clientInfo';

/** The params field `Mcp-Name` mirrors, by method. */
const NAME_FROM = new Map([
  ['tools/call', 'name'],
  ['prompts/get', 'name'],
  ['resources/read', 'uri'],
  ['resources/subscribe', 'uri'],
  ['resources/unsubscribe', 'uri'],
  ['tasks/get', 'taskId'],
  ['tasks/update', 'taskId'],
  ['tasks/cancel', 'taskId'],
]);

const SENTINEL_START = '=?base64?';
const SENTINEL_END = '?=';

type Fields = Record<string, unknown>;

const fields = (v: unknown): Fields | undefined =>
  v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Fields) : undefined;

/** A header value as SEP-2243 writes it: printable ASCII as it is, anything else as its UTF-8 in base64. */
export const headerValue = (s: string): string => {
  const plain =
    s.length > 0 &&
    s === s.trim() &&
    /^[\t\x20-\x7e]*$/.test(s) &&
    !(s.startsWith(SENTINEL_START) && s.endsWith(SENTINEL_END));
  return plain ? s : `${SENTINEL_START}${Buffer.from(s, 'utf8').toString('base64')}${SENTINEL_END}`;
};

/** The envelope's version, or nothing for a message that is not one request in it. */
const envelopeVersion = (m: Fields): string | undefined => {
  if (m.id === undefined || typeof m.method !== 'string') return undefined;
  const v = fields(fields(m.params)?._meta)?.[PROTOCOL_VERSION_KEY];
  return typeof v === 'string' ? v : undefined;
};

/** The headers a request body needs, when it is one request in the 2026-07-28 envelope. */
export const envelopeHeaders = (body: string): Record<string, string> | undefined => {
  if (!body.includes(PROTOCOL_VERSION_KEY)) return undefined;
  let m: Fields | undefined;
  try {
    m = fields(JSON.parse(body));
  } catch {
    return undefined;
  }
  const version = m && envelopeVersion(m);
  if (!m || !version) return undefined;
  const method = m.method as string;
  const headers: Record<string, string> = {
    'mcp-protocol-version': version,
    'mcp-method': method,
  };
  const field = NAME_FROM.get(method);
  const name = field ? fields(m.params)?.[field] : undefined;
  if (typeof name === 'string') headers['mcp-name'] = headerValue(name);
  return headers;
};

/** The `_meta` entries that make a request the client's in the envelope, from one of its requests. */
export const envelopeOf = (params: unknown): Fields | undefined => {
  const meta = fields(fields(params)?._meta);
  if (typeof meta?.[PROTOCOL_VERSION_KEY] !== 'string') return undefined;
  const keys = [PROTOCOL_VERSION_KEY, CLIENT_CAPABILITIES_KEY, CLIENT_INFO_KEY];
  return Object.fromEntries(keys.filter((k) => k in meta).map((k) => [k, meta[k]]));
};

/** The envelope as `initialize` params say the same: the client, its version and capabilities. */
export const asInitialize = (envelope: Fields): Fields => ({
  protocolVersion: envelope[PROTOCOL_VERSION_KEY],
  capabilities: envelope[CLIENT_CAPABILITIES_KEY],
  clientInfo: envelope[CLIENT_INFO_KEY],
});

/** A server's JSON-RPC error answered with 400, as an answer the transport passes on. */
const asAnswer = async (response: Response): Promise<Response> => {
  const text = await response.text();
  let error = false;
  try {
    const m = fields(JSON.parse(text));
    error = m?.jsonrpc === '2.0' && typeof fields(m.error)?.code === 'number';
  } catch {
    // Not JSON: the transport reports the status with the text.
  }
  const r = new Response(text, {
    status: error ? 200 : response.status,
    statusText: error ? 'OK' : response.statusText,
    headers: error ? { 'content-type': 'application/json' } : response.headers,
  });
  Object.defineProperty(r, 'url', { value: response.url });
  return r;
};

/**
 * `base`, with each envelope request's headers set from its body, and the
 * server's JSON-RPC error for one passed on to Claude as the server wrote it
 * rather than as the transport's HTTP error.
 */
export const envelopeFetch =
  (base: FetchLike): FetchLike =>
  async (url, init) => {
    const extra =
      init?.method === 'POST' && typeof init.body === 'string'
        ? envelopeHeaders(init.body)
        : undefined;
    if (!extra) return base(url, init);
    const headers = new Headers(init?.headers);
    for (const [k, v] of Object.entries(extra)) headers.set(k, v);
    const response = await base(url, { ...init, headers });
    return response.status === 400 ? asAnswer(response) : response;
  };
