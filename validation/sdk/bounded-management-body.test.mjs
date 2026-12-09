/* Offline consumer-boundary tests, not a VM qualification.
 * Run with Node22: node --test validation/sdk/bounded-management-body.test.mjs
 * Uses actual loopback HTTP chunked responses and fetch stream cancellation.
 */
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { readManagementBody, readControlReply, ManagementBodyLimitError } from './bounded-management-body.mjs';
import { readFile } from 'node:fs/promises';
import { runInNewContext } from 'node:vm';

test('acceptance generic catch permits only exact SDK503 safe diagnostics', async () => {
  const source = await readFile(new URL('./acceptance.mjs', import.meta.url), 'utf8');
  const helper = source.slice(source.indexOf('function serviceBusyClassification('), source.indexOf('\nfunction check('));
  const start = source.indexOf('  process.exitCode = 1;\n  result = { ok: false, phase, check:');
  const failureCatch = source.slice(start, source.indexOf('\n} finally {', start));
  class ServiceBusyError extends Error {
    constructor(message) { super(message); this.statusCode = 503; }
  }
  class Failure extends Error {}
  const prefix = 'Service temporarily unavailable, please retry - ';
  const evaluate = error => JSON.parse(runInNewContext(`${helper}\nlet result;\n${failureCatch}\nJSON.stringify(result)`, {
    error, ServiceBusyError, Failure, process: {}, phase: 'create', observations: [], cleanupErrors: [], state: undefined,
  }));
  for (const [message, classification] of [
    ['no accepting execution node', 'placement_none'],
    ['sandbox identity unavailable', 'identity_unavailable'],
    ['sandbox initialization failed', 'initialization_refused'],
    ['prepared template creation was not accepted', 'prepared_submission_not_accepted'],
  ]) {
    assert.deepEqual(evaluate(new ServiceBusyError(prefix + message)), {
      ok: false, phase: 'create', check: 'operation_failed', errorType: 'ServiceBusyError',
      observed: {}, observations: [], cleanupErrors: [], serviceBusyClassification: classification,
    });
    for (const value of [message, prefix + message + '\n', prefix + message + ' SECRET /private/key',
      'injected ' + prefix + message, prefix + prefix + message, prefix + JSON.stringify({ message }),
      prefix + message.toUpperCase()]) {
      const result = evaluate(new ServiceBusyError(value));
      assert.equal(Object.hasOwn(result, 'serviceBusyClassification'), false);
      assert.equal(JSON.stringify(result).includes('SECRET'), false);
      assert.equal(JSON.stringify(result).includes('/private/key'), false);
    }
    for (const statusCode of [undefined, null, '503', 502, 429, 200]) {
      const error = new ServiceBusyError(prefix + message);
      error.statusCode = statusCode;
      assert.equal(Object.hasOwn(evaluate(error), 'serviceBusyClassification'), false);
    }
    assert.equal(Object.hasOwn(evaluate(Object.assign(new Error(prefix + message), { statusCode: 503 })),
      'serviceBusyClassification'), false);
  }
  for (const message of [null, undefined, 503, {}, { toString() { throw new Error('must not stringify'); } },
    prefix + 'unknown SECRET /private/key', 'Service temporarily unavailable, please retry']) {
    const error = new ServiceBusyError('');
    error.message = message;
    assert.equal(Object.hasOwn(evaluate(error), 'serviceBusyClassification'), false);
  }
  const failure = Object.assign(new Failure(), { check: 'original_check', observed: { exitCode: 7 } });
  assert.deepEqual(evaluate(failure), { ok: false, phase: 'create', check: 'original_check', errorType: 'Failure',
    observed: { exitCode: 7 }, observations: [], cleanupErrors: [] });
});

async function fixture(t, handler) {
  const server = createServer(handler);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(async () => {
    server.closeAllConnections();
    await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  });
  return 'http://127.0.0.1:' + server.address().port;
}

function deadline(promise, ms, label) {
  let timer;
  const timeout = new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(label)), ms); });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

test('data denials preserve exact plain-text HTTP bodies instead of requiring JSON', { timeout: 5000 }, async t => {
  const url = await fixture(t, (request, response) => {
    response.writeHead(request.url === '/expired' ? 410 : 401, { 'Content-Type': 'text/plain; charset=utf-8' });
    response.write(request.url === '/expired' ? 'sandbox ' : 'invalid sandbox ');
    response.end(request.url === '/expired' ? 'expired\n' : 'credentials\n');
  });
  const expired = await fetch(url + '/expired', { signal: AbortSignal.timeout(3000) });
  assert.equal(expired.status, 410);
  assert.equal(await readControlReply(expired, true), 'sandbox expired\n');
  const removed = await fetch(url + '/removed', { signal: AbortSignal.timeout(3000) });
  assert.equal(removed.status, 401);
  assert.equal(await readControlReply(removed, true), 'invalid sandbox credentials\n');
});

test('management replies remain strict JSON even when their media type is plain text', { timeout: 5000 }, async t => {
  const url = await fixture(t, (_request, response) => {
    response.writeHead(404, { 'Content-Type': 'text/plain' });
    response.end('sandbox not found\n');
  });
  const response = await fetch(url, { signal: AbortSignal.timeout(3000) });
  await assert.rejects(readControlReply(response), SyntaxError);
});

test('declared data JSON is decoded and malformed JSON never falls back to text', { timeout: 5000 }, async t => {
  const url = await fixture(t, (request, response) => {
    response.writeHead(401, { 'Content-Type': 'application/json; charset=utf-8' });
    response.end(request.url === '/valid' ? '{"message":"invalid sandbox credentials"}' : 'not-json');
  });
  const valid = await fetch(url + '/valid', { signal: AbortSignal.timeout(3000) });
  assert.deepEqual(await readControlReply(valid, true), { message: 'invalid sandbox credentials' });
  const malformed = await fetch(url + '/malformed', { signal: AbortSignal.timeout(3000) });
  await assert.rejects(readControlReply(malformed, true), SyntaxError);
});

test('an acknowledged empty management reply has no JSON payload', { timeout: 5000 }, async t => {
  const url = await fixture(t, (_request, response) => { response.writeHead(204); response.end(); });
  const response = await fetch(url, { signal: AbortSignal.timeout(3000) });
  assert.equal(response.status, 204);
  assert.equal(await readControlReply(response), null);
});

test('plain-text denial decoding preserves a leading UTF-8 BOM for exact comparison', { timeout: 5000 }, async t => {
  const url = await fixture(t, (_request, response) => {
    response.writeHead(401, { 'Content-Type': 'text/plain; charset=utf-8' });
    response.write(Buffer.from([0xef, 0xbb, 0xbf]));
    response.end('invalid sandbox credentials\n');
  });
  const response = await fetch(url, { signal: AbortSignal.timeout(3000) });
  assert.equal(await readControlReply(response, true), '\uFEFFinvalid sandbox credentials\n');
});

test('empty declared data JSON remains a decoding failure', { timeout: 5000 }, async t => {
  const url = await fixture(t, (request, response) => {
    response.writeHead(401, { 'Content-Type': request.url === '/problem' ? 'application/problem+json' : 'application/json' });
    response.end();
  });
  for (const path of ['/json', '/problem']) {
    const response = await fetch(url + path, { signal: AbortSignal.timeout(3000) });
    await assert.rejects(readControlReply(response, true), SyntaxError);
  }
});

test('accepts exactly 65536 chunked bytes, including a split UTF-8 character', { timeout: 5000 }, async t => {
  const expected = Buffer.from('x'.repeat(65532) + '\u{1f680}');
  const url = await fixture(t, (_request, response) => {
    response.writeHead(200, { 'Content-Type': 'application/json' });
    for (let offset = 0; offset < 65533; offset += 4096) {
      response.write(expected.subarray(offset, Math.min(offset + 4096, 65533)));
    }
    setImmediate(() => response.end(expected.subarray(65533)));
  });
  const response = await fetch(url, { signal: AbortSignal.timeout(3000) });
  assert.equal(response.headers.get('content-length'), null);
  assert.equal(response.headers.get('transfer-encoding'), 'chunked');
  const body = await readManagementBody(response);
  assert.equal(body.byteLength, 65536);
  assert.equal(new TextDecoder('utf-8', { fatal: true }).decode(body), 'x'.repeat(65532) + '\u{1f680}');
});

test('rejects byte 65537 and cancels an unfinished chunked HTTP response', { timeout: 5000 }, async t => {
  let closed;
  const peerClosed = new Promise(resolve => { closed = resolve; });
  let sentOverflow = false;
  const url = await fixture(t, (_request, response) => {
    response.on('close', closed);
    response.writeHead(200, { 'Content-Type': 'application/json' });
    const chunk = Buffer.alloc(4096, 0x78);
    let remaining = 16;
    function sendChunk() {
      if (response.destroyed) return;
      if (remaining-- > 0) {
        response.write(chunk);
        setImmediate(sendChunk);
      } else {
        sentOverflow = true;
        response.write('!');
        // Deliberately never end: arrayBuffer() would wait for timeout.
      }
    }
    sendChunk();
  });
  const response = await fetch(url, { signal: AbortSignal.timeout(4000) });
  await assert.rejects(deadline(readManagementBody(response), 2000, 'overflow_waited_for_end_of_body'),
                       error => error instanceof ManagementBodyLimitError && error.message === 'bounded_reply_required');
  assert.equal(sentOverflow, true);
  await deadline(peerClosed, 2000, 'overflow_did_not_cancel_http_peer');
});

test('original fetch deadline bounds a stalled body after headers arrive', { timeout: 5000 }, async t => {
  let closed;
  const peerClosed = new Promise(resolve => { closed = resolve; });
  const url = await fixture(t, (_request, response) => {
    response.on('close', closed);
    response.writeHead(200, { 'Content-Type': 'application/json' });
    response.flushHeaders();
    response.write('{');
    // No more bytes: the same signal used for fetch must end consumption.
  });
  const response = await fetch(url, { signal: AbortSignal.timeout(1000) });
  await assert.rejects(deadline(readManagementBody(response), 2500, 'body_ignored_original_fetch_deadline'),
                       error => ['AbortError', 'TimeoutError'].includes(error.name));
  await deadline(peerClosed, 1000, 'deadline_did_not_close_http_peer');
});

test('accepts a real empty 204 response without inventing a JSON body', { timeout: 5000 }, async t => {
  const url = await fixture(t, (_request, response) => { response.writeHead(204); response.end(); });
  const response = await fetch(url, { signal: AbortSignal.timeout(3000) });
  assert.equal((await readManagementBody(response)).byteLength, 0);
});

test('a never-settling cancellation promise cannot hide the original limit failure', { timeout: 2000 }, async () => {
  let cancellationRequested = false;
  const response = new Response(new ReadableStream({
    start(controller) { controller.enqueue(new Uint8Array(65537)); },
    cancel() {
      cancellationRequested = true;
      return new Promise(() => {});
    },
  }));
  await assert.rejects(deadline(readManagementBody(response), 1000, 'reader_awaited_stalled_cancellation'),
                       error => error instanceof ManagementBodyLimitError);
  assert.equal(cancellationRequested, true);
});
