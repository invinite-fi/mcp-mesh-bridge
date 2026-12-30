import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, test } from 'node:test';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import type { JSONRPCMessage } from '@modelcontextprotocol/sdk/types.js';
import { bridge, describeClient } from '../src/bridge.js';
import { signIn } from '../src/oauth.js';
import type { SecretStore } from '../src/store.js';
import { UPLOAD_META_KEY } from '../src/upload.js';
import { browser, freePort, memoryStore, MODERN, startFake, type Fake } from './fake.js';

const VERSION = '2025-06-18';
const cleanups: (() => Promise<void>)[] = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()?.();
});

type Claude = {
  request: (method: string, params?: Record<string, unknown>) => Promise<JSONRPCMessage>;
  /** The methods of the notifications Claude was sent. */
  notifications: string[];
  notify: (method: string) => Promise<void>;
};

/** Claude's side of a bridge to `url`. */
const connect = async (
  url: URL,
  store: SecretStore,
  open: (u: string) => Promise<void>,
  extra: {
    clientId?: string;
    pickFile?: () => Promise<string | undefined>;
    log?: (message: string) => void;
  } = {},
): Promise<Claude> => {
  const [claude, side] = InMemoryTransport.createLinkedPair();
  const { pickFile, log = () => undefined, ...signInExtra } = extra;
  const session = signIn({
    serverUrl: url.href,
    port: await freePort(),
    store,
    openBrowser: open,
    log: () => undefined,
    timeout: 10_000,
    ...signInExtra,
  });
  const running = bridge(side, {
    url,
    signIn: session,
    log,
    ...(pickFile ? { pickFile } : {}),
  });
  const answers = new Map<string | number, (m: JSONRPCMessage) => void>();
  const notifications: string[] = [];
  claude.onmessage = (m) => {
    if ('id' in m && m.id !== undefined && !('method' in m)) answers.get(m.id)?.(m);
    else if ('method' in m && !('id' in m)) notifications.push(m.method);
  };
  await claude.start();
  cleanups.push(async () => {
    await claude.close();
    await running;
  });
  let id = 0;
  return {
    request: (method, params) =>
      new Promise((resolve) => {
        const rid = ++id;
        answers.set(rid, resolve);
        void claude.send({ jsonrpc: '2.0', id: rid, method, ...(params ? { params } : {}) });
      }),
    notify: (method) => claude.send({ jsonrpc: '2.0', method }),
    notifications,
  };
};

const initialize = (c: Claude) =>
  c.request('initialize', {
    protocolVersion: VERSION,
    capabilities: {},
    clientInfo: { name: 'test', version: '1' },
  });

/** A store that holds a sign-in to `fake`. */
const signedInStore = async (fake: Fake) => {
  const store = memoryStore();
  await initialize(await connect(fake.mcp, store, browser().open));
  fake.initializes = 0;
  return store;
};

/** What a 2026-07-28 client sends in each request's `_meta`, in place of `initialize`. */
const ENVELOPE = {
  'io.modelcontextprotocol/protocolVersion': MODERN,
  'io.modelcontextprotocol/clientCapabilities': { elicitation: { form: {} } },
  'io.modelcontextprotocol/clientInfo': { name: 'claude-ai', version: '0.2.0' },
};

const enveloped = (params: Record<string, unknown> = {}, meta: object = ENVELOPE) => ({
  ...params,
  _meta: meta,
});

const result = (m: JSONRPCMessage): Record<string, unknown> => {
  assert.ok('result' in m, `expected a result, got ${JSON.stringify(m)}`);
  return m.result as Record<string, unknown>;
};

const started = async (opts: Parameters<typeof startFake>[0] = {}): Promise<Fake> => {
  const fake = await startFake(opts);
  cleanups.push(fake.close);
  return fake;
};

test('relays a session after signing in with registration and PKCE', async () => {
  const fake = await started();
  const b = browser();
  const claude = await connect(fake.mcp, memoryStore(), b.open);

  assert.equal(result(await initialize(claude)).protocolVersion, VERSION);
  assert.equal(b.opened.length, 1, 'one browser sign-in');
  assert.equal(fake.registrations, 1);
  assert.deepEqual(fake.grants, ['authorization_code']);

  await claude.notify('notifications/initialized');
  const tools = result(await claude.request('tools/list')).tools as { name: string }[];
  assert.deepEqual(
    tools.map((t) => t.name),
    ['echo'],
  );
  const call = result(await claude.request('tools/call', { name: 'echo', arguments: { a: 1 } }));
  assert.deepEqual(call.content, [{ type: 'text', text: '{"a":1}' }]);
  // The negotiated version travels on every request after initialize.
  assert.ok(fake.protocolVersions.length >= 2);
  assert.ok(fake.protocolVersions.every((v) => v === VERSION));
});

test('a later run uses the stored sign-in without a browser', async () => {
  const fake = await started();
  const store = memoryStore();
  await initialize(await connect(fake.mcp, store, browser().open));

  const again = browser();
  const claude = await connect(fake.mcp, store, again.open);
  assert.equal(result(await initialize(claude)).protocolVersion, VERSION);
  assert.equal(again.opened.length, 0);
  assert.equal(fake.registrations, 1, 'the registration is reused');
});

test('an expired access token is refreshed without a browser', async () => {
  const fake = await started();
  const b = browser();
  const claude = await connect(fake.mcp, memoryStore(), b.open);
  await initialize(claude);
  await claude.notify('notifications/initialized');

  fake.valid.clear();
  const tools = result(await claude.request('tools/list')).tools as unknown[];
  assert.equal(tools.length, 1);
  assert.deepEqual(fake.grants, ['authorization_code', 'refresh_token']);
  assert.equal(b.opened.length, 1, 'no second browser sign-in');
});

test('a session the server forgot is started again and the request retried', async () => {
  const fake = await started();
  const claude = await connect(fake.mcp, memoryStore(), browser().open);
  await initialize(claude);
  await claude.notify('notifications/initialized');

  fake.forget();
  const tools = result(await claude.request('tools/list')).tools as unknown[];
  assert.equal(tools.length, 1);
  assert.equal(fake.initializes, 2);
});

test('requests meeting a forgotten session together share one new session', async () => {
  const fake = await started();
  const claude = await connect(fake.mcp, memoryStore(), browser().open);
  await initialize(claude);
  await claude.notify('notifications/initialized');

  fake.forget();
  const answers = await Promise.all([
    claude.request('tools/list'),
    claude.request('tools/call', { name: 'echo', arguments: { n: 1 } }),
    claude.request('tools/call', { name: 'echo', arguments: { n: 2 } }),
  ]);
  for (const a of answers) result(a);
  assert.equal(fake.initializes, 2);
});

test('a static client signs in without registering', async () => {
  const fake = await started({ staticClient: 'pre-registered' });
  const claude = await connect(fake.mcp, memoryStore(), browser().open, {
    clientId: 'pre-registered',
  });
  assert.equal(result(await initialize(claude)).protocolVersion, VERSION);
  assert.equal(fake.registrations, 0);
});

test('an unreachable server is answered with a sentence about the network', async () => {
  const url = new URL(`http://127.0.0.1:${await freePort()}/mcp`);
  const claude = await connect(url, memoryStore(), browser().open);
  const answer = await initialize(claude);
  assert.ok('error' in answer, JSON.stringify(answer));
  assert.match(answer.error.message, /Cannot reach http:\/\/127\.0\.0\.1:\d+ \(ECONNREFUSED\)/);
  assert.match(answer.error.message, /VPN or mesh/);
});

test('advertises upload_local_file when the server offers start_upload and streams files from disk', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'mcp-mesh-bridge-e2e-'));
  cleanups.push(() => rm(dir, { recursive: true, force: true }));
  const sample = join(dir, 'Proposal.pdf');
  const bytes = Buffer.from('%PDF-1.7\nhello binary upload\n');
  await writeFile(sample, bytes);

  const fake = await started({ uploads: true });
  const claude = await connect(fake.mcp, memoryStore(), browser().open, {
    pickFile: async () => sample,
  });
  await initialize(claude);
  await claude.notify('notifications/initialized');

  const tools = result(await claude.request('tools/list')).tools as {
    name: string;
    description?: string;
    inputSchema: { properties?: Record<string, unknown>; required?: string[] };
  }[];
  assert.deepEqual(
    tools.map((t) => t.name),
    ['echo', 'start_upload', 'upload_local_file'],
  );
  // The bridge's tool takes the server's own arguments, less the file's name and size.
  const local = tools.find((t) => t.name === 'upload_local_file');
  assert.deepEqual(Object.keys(local?.inputSchema.properties ?? {}).sort(), ['keep', 'path']);
  assert.equal(local?.inputSchema.required, undefined);
  assert.match(local?.description ?? '', /store_file/);

  // 1. Upload by explicit local path (with keep flag).
  const byPath = result(
    await claude.request('tools/call', {
      name: 'upload_local_file',
      arguments: { path: sample, keep: true },
    }),
  ) as { isError?: boolean; content: { text: string }[] };
  assert.notEqual(byPath.isError, true, byPath.content[0]?.text);
  const match1 = /upload_id: (\S+)/.exec(byPath.content[0]?.text ?? '');
  assert.ok(match1?.[1]);
  const stored1 = fake.uploaded.get(match1[1]);
  assert.equal(stored1?.filename, 'Proposal.pdf');
  assert.deepEqual(stored1?.bytes, bytes);
  assert.equal(stored1?.keep, true);
  // What to do next is the server's word, without the upload URL.
  assert.match(byPath.content[0]?.text ?? '', /Then call store_file/);
  assert.doesNotMatch(byPath.content[0]?.text ?? '', /tok-|upload_url|add_source/);

  // 2. Upload via native picker fallback (path omitted), even across a forgotten session.
  fake.forget();
  const byPicker = result(
    await claude.request('tools/call', {
      name: 'upload_local_file',
      arguments: {},
    }),
  ) as { isError?: boolean; content: { text: string }[] };
  assert.notEqual(byPicker.isError, true, byPicker.content[0]?.text);
  const match2 = /upload_id: (\S+)/.exec(byPicker.content[0]?.text ?? '');
  assert.ok(match2?.[1]);
  assert.deepEqual(fake.uploaded.get(match2[1])?.bytes, bytes);
  assert.equal(fake.initializes, 2, 'recovered forgotten session for bridge call');
});

test('refuses cross-origin upload_url returned by a server', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'mcp-mesh-bridge-xorigin-'));
  cleanups.push(() => rm(dir, { recursive: true, force: true }));
  const sample = join(dir, 'Deck.pptx');
  await writeFile(sample, 'PK\x03\x04deck');

  const fake = await started({ uploads: true, uploadUrlOrigin: 'https://other.example' });
  const claude = await connect(fake.mcp, memoryStore(), browser().open);
  await initialize(claude);
  await claude.notify('notifications/initialized');

  const res = result(
    await claude.request('tools/call', {
      name: 'upload_local_file',
      arguments: { path: sample },
    }),
  ) as { isError?: boolean; content: { text: string }[] };
  assert.equal(res.isError, true);
  assert.match(res.content[0]?.text ?? '', /only uploads to/);
  assert.equal(fake.uploaded.size, 0);
});

test('refuses upload_local_file without touching the picker or filesystem when start_upload is absent', async () => {
  const fake = await started({ uploads: false });
  let pickerCalled = false;
  const claude = await connect(fake.mcp, memoryStore(), browser().open, {
    pickFile: async () => {
      pickerCalled = true;
      return '/tmp/should-not-be-picked.pdf';
    },
  });
  await initialize(claude);
  await claude.notify('notifications/initialized');

  const res = result(
    await claude.request('tools/call', {
      name: 'upload_local_file',
      arguments: {},
    }),
  ) as { isError?: boolean; content: { text: string }[] };
  assert.equal(res.isError, true);
  assert.match(res.content[0]?.text ?? '', /does not support upload_local_file/);
  assert.equal(pickerCalled, false, 'must not open file picker when server lacks start_upload');
});

test('relays upload_local_file to the server when the server defines its own upload_local_file tool', async () => {
  const fake = await started({ uploads: true, ownUploadTool: true });
  const claude = await connect(fake.mcp, memoryStore(), browser().open);
  await initialize(claude);
  await claude.notify('notifications/initialized');

  const tools = result(await claude.request('tools/list')).tools as { name: string }[];
  assert.deepEqual(
    tools.map((t) => t.name),
    ['echo', 'start_upload', 'upload_local_file'],
  );

  const res = result(
    await claude.request('tools/call', {
      name: 'upload_local_file',
      arguments: { custom: 'arg' },
    }),
  ) as { isError?: boolean; content: { text: string }[] };
  assert.notEqual(res.isError, true);
  assert.equal(res.content[0]?.text, 'server-handled:{"custom":"arg"}');
});

test('augments paginated tools/list only on the page that offers start_upload', async () => {
  const fake = await started({ uploads: true, paginatedTools: true });
  const claude = await connect(fake.mcp, memoryStore(), browser().open);
  await initialize(claude);
  await claude.notify('notifications/initialized');

  const page1 = result(await claude.request('tools/list')) as {
    tools: { name: string }[];
    nextCursor?: string;
  };
  assert.deepEqual(
    page1.tools.map((t) => t.name),
    ['echo'],
  );
  assert.equal(page1.nextCursor, 'page-2');

  const page2 = result(await claude.request('tools/list', { cursor: page1.nextCursor })) as {
    tools: { name: string }[];
    nextCursor?: string;
  };
  assert.deepEqual(
    page2.tools.map((t) => t.name),
    ['start_upload', 'upload_local_file'],
  );
  assert.equal(page2.nextCursor, undefined);
});

const toolNames = async (claude: Claude): Promise<string[]> =>
  (result(await claude.request('tools/list')).tools as { name: string }[]).map((t) => t.name);

const callUpload = async (claude: Claude, args: Record<string, unknown>) =>
  result(await claude.request('tools/call', { name: 'upload_local_file', arguments: args })) as {
    isError?: boolean;
    content: { text: string }[];
  };

test('a start_upload for something else gets no upload_local_file', async () => {
  const fake = await started({
    uploads: true,
    startUploadTool: {
      name: 'start_upload',
      inputSchema: { type: 'object', properties: { job: { type: 'string' } } },
    },
  });
  let pickerCalled = false;
  const claude = await connect(fake.mcp, memoryStore(), browser().open, {
    pickFile: async () => {
      pickerCalled = true;
      return undefined;
    },
  });
  await initialize(claude);
  await claude.notify('notifications/initialized');

  assert.deepEqual(await toolNames(claude), ['echo', 'start_upload']);
  const res = await callUpload(claude, {});
  assert.equal(res.isError, true);
  assert.match(res.content[0]?.text ?? '', /offers no start_upload the bridge can use/);
  assert.equal(pickerCalled, false);
});

test('a start_upload marked in its _meta gets upload_local_file whatever its schema', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'mcp-mesh-bridge-meta-'));
  cleanups.push(() => rm(dir, { recursive: true, force: true }));
  const sample = join(dir, 'Notes.pdf');
  await writeFile(sample, '%PDF-1.7 meta');

  const fake = await started({
    uploads: true,
    startUploadTool: {
      name: 'start_upload',
      inputSchema: { type: 'object' },
      _meta: { [UPLOAD_META_KEY]: { version: 1 } },
    },
  });
  const claude = await connect(fake.mcp, memoryStore(), browser().open);
  await initialize(claude);
  await claude.notify('notifications/initialized');

  assert.deepEqual(await toolNames(claude), ['echo', 'start_upload', 'upload_local_file']);
  const res = await callUpload(claude, { path: sample });
  assert.notEqual(res.isError, true, res.content[0]?.text);
});

test('tools changing on the server have upload support asked again', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'mcp-mesh-bridge-changed-'));
  cleanups.push(() => rm(dir, { recursive: true, force: true }));
  const sample = join(dir, 'Later.pdf');
  await writeFile(sample, '%PDF-1.7 later');

  const fake = await started({ uploads: true, toggle: true });
  const claude = await connect(fake.mcp, memoryStore(), browser().open);
  await initialize(claude);
  await claude.notify('notifications/initialized');

  // No start_upload yet: the bridge learns the server has no upload.
  assert.deepEqual(await toolNames(claude), ['echo', 'toggle_uploads']);
  assert.equal((await callUpload(claude, { path: sample })).isError, true);

  // The server lists start_upload and says its tools changed; Claude hears it too.
  await claude.request('tools/call', { name: 'toggle_uploads', arguments: {} });
  assert.ok(claude.notifications.includes('notifications/tools/list_changed'));

  // Without a new tools/list, the bridge asks the server again and uploads.
  const res = await callUpload(claude, { path: sample });
  assert.notEqual(res.isError, true, res.content[0]?.text);
  assert.equal(fake.uploaded.size, 1);
});

test('a 2026-07-28 request carries its version, method and name as headers', async () => {
  const fake = await started();
  const lines: string[] = [];
  const claude = await connect(fake.mcp, await signedInStore(fake), browser().open, {
    log: (m) => lines.push(m),
  });

  const discover = result(await claude.request('server/discover', enveloped()));
  assert.deepEqual(discover.supportedVersions, [MODERN]);
  const call = result(
    await claude.request('tools/call', enveloped({ name: 'echo', arguments: { a: 1 } })),
  );
  assert.deepEqual(call.content, [{ type: 'text', text: '{"a":1}' }]);

  assert.equal(fake.initializes, 0);
  assert.deepEqual(fake.modern.at(-1), {
    method: 'tools/call',
    version: MODERN,
    headerMethod: 'tools/call',
    name: 'echo',
  });
  // Logged once, from the envelope, as an `initialize` would be.
  assert.deepEqual(
    lines.filter((l) => l.includes('connected')),
    ['claude-ai 0.2.0 connected: protocol 2026-07-28, capabilities {"elicitation":{"form":{}}}'],
  );
});

test("a server's JSON-RPC error answered with 400 reaches Claude as the server wrote it", async () => {
  const fake = await started();
  const claude = await connect(fake.mcp, await signedInStore(fake), browser().open);
  const answer = await claude.request(
    'server/discover',
    enveloped({}, { 'io.modelcontextprotocol/protocolVersion': '2099-01-01' }),
  );
  assert.ok('error' in answer, JSON.stringify(answer));
  assert.equal(answer.error.code, -32022);
  assert.equal(answer.error.message, 'unsupported protocol version 2099-01-01');
});

test("the bridge's own requests carry the envelope of a 2026-07-28 client", async () => {
  const dir = await mkdtemp(join(tmpdir(), 'mcp-mesh-bridge-modern-'));
  cleanups.push(() => rm(dir, { recursive: true, force: true }));
  const sample = join(dir, 'Notes.pdf');
  await writeFile(sample, '%PDF-1.7\nmodern\n');

  const fake = await started({ uploads: true });
  const claude = await connect(fake.mcp, await signedInStore(fake), browser().open);
  await claude.request('server/discover', enveloped());

  const upload = result(
    await claude.request(
      'tools/call',
      enveloped({ name: 'upload_local_file', arguments: { path: sample } }),
    ),
  ) as { isError?: boolean; content: { text: string }[] };
  assert.notEqual(upload.isError, true, upload.content[0]?.text);
  assert.equal(fake.uploaded.size, 1);
  assert.equal(fake.initializes, 0);
  assert.ok(fake.modern.some((r) => r.method === 'tools/list'));
  assert.ok(fake.modern.some((r) => r.name === 'start_upload'));
});

test('the client and what it declares are logged as it connects', () => {
  assert.equal(
    describeClient({
      protocolVersion: VERSION,
      capabilities: { elicitation: { form: {} } },
      clientInfo: { name: 'claude-ai', version: '0.1.0' },
    }),
    'claude-ai 0.1.0 connected: protocol 2025-06-18, capabilities {"elicitation":{"form":{}}}',
  );
  assert.equal(
    describeClient(undefined),
    'an unnamed client connected: protocol none, capabilities {}',
  );
});

test('a `server/discover` that needs a sign-in is refused, and `initialize` opens the browser', async () => {
  const fake = await started();
  const b = browser();
  const claude = await connect(fake.mcp, memoryStore(), b.open);
  const refused = await claude.request('server/discover', enveloped());
  assert.ok('error' in refused && /not signed in/.test(refused.error.message));
  assert.equal(b.opened.length, 0);

  assert.equal(result(await initialize(claude)).protocolVersion, VERSION);
  assert.equal(b.opened.length, 1);
  assert.ok('result' in (await claude.request('server/discover', enveloped())));
});
