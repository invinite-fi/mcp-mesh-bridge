import assert from 'node:assert/strict';
import { test } from 'node:test';
import { envelopeHeaders, headerValue } from '../src/era.js';

const request = (method: string, params: Record<string, unknown>) =>
  JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });

const META = { 'io.modelcontextprotocol/protocolVersion': '2026-07-28' };

test('a header value is printable ASCII as it is, and anything else in base64', () => {
  assert.equal(headerValue('read_page'), 'read_page');
  const wrapped = (s: string) => `=?base64?${Buffer.from(s, 'utf8').toString('base64')}?=`;
  assert.equal(headerValue('kb://sivu/ä'), wrapped('kb://sivu/ä'));
  assert.equal(headerValue(' padded'), '=?base64?IHBhZGRlZA==?=');
  assert.equal(headerValue(''), '=?base64??=');
  // A value that looks wrapped already is wrapped again, so it decodes as itself.
  assert.equal(headerValue('=?base64?eA==?='), wrapped('=?base64?eA==?='));
});

test('only a request in the envelope gets headers, from its own body', () => {
  assert.deepEqual(envelopeHeaders(request('tools/call', { name: 'search', _meta: META })), {
    'mcp-protocol-version': '2026-07-28',
    'mcp-method': 'tools/call',
    'mcp-name': 'search',
  });
  assert.deepEqual(envelopeHeaders(request('resources/read', { uri: 'kb://a', _meta: META })), {
    'mcp-protocol-version': '2026-07-28',
    'mcp-method': 'resources/read',
    'mcp-name': 'kb://a',
  });
  assert.deepEqual(envelopeHeaders(request('tools/list', { _meta: META })), {
    'mcp-protocol-version': '2026-07-28',
    'mcp-method': 'tools/list',
  });
  // A legacy request, even one whose arguments name the key.
  const legacy = request('tools/call', {
    name: 'search',
    arguments: { query: 'io.modelcontextprotocol/protocolVersion' },
  });
  assert.equal(envelopeHeaders(legacy), undefined);
  // A notification, and a batch.
  const note = JSON.stringify({
    jsonrpc: '2.0',
    method: 'notifications/x',
    params: { _meta: META },
  });
  assert.equal(envelopeHeaders(note), undefined);
  assert.equal(envelopeHeaders(`[${request('tools/list', { _meta: META })}]`), undefined);
});
