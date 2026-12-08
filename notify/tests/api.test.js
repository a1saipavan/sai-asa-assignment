const test = require('node:test');
const assert = require('node:assert/strict');

process.env.SERVICE_KEY = process.env.SERVICE_KEY || 'test-notification-service-key-0123456789';
process.env.WEBHOOK_ALLOWED_HOSTS = process.env.WEBHOOK_ALLOWED_HOSTS || 'example.com';

const app = require('../src/index');
const config = require('../src/config');

const BASE_URL = `http://127.0.0.1:${config.PORT}`;
let server;

test.before(async () => {
  await new Promise((resolve) => {
    server = app.listen(config.PORT, resolve);
  });
});

test.after(async () => {
  await new Promise((resolve) => server.close(resolve));
});

async function request(path, method = 'GET', body, authenticated = true) {
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (authenticated) headers['X-Service-Key'] = config.SERVICE_KEY;
  const response = await fetch(`${BASE_URL}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const responseBody = response.status === 204 ? undefined : await response.json();
  return { status: response.status, body: responseBody };
}

test('GET /health is public and returns ok', async () => {
  const { status, body } = await request('/health', 'GET', undefined, false);
  assert.equal(status, 200);
  assert.equal(body.status, 'ok');
});

test('webhook management and notify endpoints require a service key', async () => {
  const list = await request('/webhooks', 'GET', undefined, false);
  const notify = await request('/notify', 'POST', { event: 'scan.created', payload: {} }, false);
  assert.equal(list.status, 401);
  assert.equal(notify.status, 401);
});

test('POST /webhooks registers a webhook for an allowlisted HTTPS hostname', async () => {
  const { status, body } = await request('/webhooks', 'POST', {
    url: 'https://example.com/hook',
    events: ['scan.created'],
  });
  assert.equal(status, 201);
  assert.ok(body.id);
  assert.equal(body.url, 'https://example.com/hook');
});

test('POST /webhooks rejects missing URL', async () => {
  const { status } = await request('/webhooks', 'POST', { events: ['scan.created'] });
  assert.equal(status, 400);
});

test('POST /webhooks rejects HTTP, loopback and non-allowlisted destinations', async () => {
  const httpUrl = await request('/webhooks', 'POST', {
    url: 'http://example.com/hook', events: ['scan.created'],
  });
  const loopbackUrl = await request('/webhooks', 'POST', {
    url: 'https://127.0.0.1/hook', events: ['scan.created'],
  });
  const unlistedUrl = await request('/webhooks', 'POST', {
    url: 'https://internal.example.net/hook', events: ['scan.created'],
  });
  assert.equal(httpUrl.status, 400);
  assert.equal(loopbackUrl.status, 400);
  assert.equal(unlistedUrl.status, 400);
});

test('POST /webhooks rejects unsupported or empty event lists', async () => {
  const empty = await request('/webhooks', 'POST', {
    url: 'https://example.com/hook', events: [],
  });
  const unsupported = await request('/webhooks', 'POST', {
    url: 'https://example.com/hook', events: ['admin.delete'],
  });
  assert.equal(empty.status, 400);
  assert.equal(unsupported.status, 400);
});

test('GET /webhooks lists registered webhooks', async () => {
  const { status, body } = await request('/webhooks');
  assert.equal(status, 200);
  assert.ok(Array.isArray(body.webhooks));
});

test('DELETE /webhooks/:id removes a webhook', async () => {
  const { body } = await request('/webhooks', 'POST', {
    url: 'https://example.com/deleteme',
    events: ['scan.updated'],
  });
  const { status } = await request(`/webhooks/${body.id}`, 'DELETE');
  assert.equal(status, 204);
});

test('DELETE /webhooks/:id returns 404 for unknown id', async () => {
  const { status } = await request('/webhooks/non-existent-id', 'DELETE');
  assert.equal(status, 404);
});

test('POST /notify requires a supported event and object payload', async () => {
  const missing = await request('/notify', 'POST', { event: 'scan.created' });
  const invalid = await request('/notify', 'POST', { event: 'unknown.event', payload: {} });
  assert.equal(missing.status, 400);
  assert.equal(invalid.status, 400);
});
