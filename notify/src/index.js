const crypto = require('node:crypto');
const dns = require('node:dns').promises;
const https = require('node:https');
const net = require('node:net');
const ipaddr = require('ipaddr.js');
const { URL } = require('node:url');
const express = require('express');
const { v4: uuidv4 } = require('uuid');
const { dispatch } = require('./dispatcher');
const store = require('./store');
const config = require('./config');

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '256kb', strict: true }));

const ALLOWED_EVENTS = new Set(['scan.created', 'scan.updated']);
let webhookDnsLookup = dns.lookup;

function requireServiceKey(req, res, next) {
  const expected = Buffer.from(config.SERVICE_KEY, 'utf8');
  const supplied = Buffer.from(req.get('X-Service-Key') || '', 'utf8');
  if (expected.length < 32) {
    return res.status(503).json({ error: 'Service authentication is not configured' });
  }
  if (supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  return next();
}

function isPublicAddress(address) {
  try {
    return ipaddr.process(address).range() === 'unicast';
  } catch {
    return false;
  }
}

async function resolveAllowedWebhook(value) {
  if (typeof value !== 'string' || value.length > 2048) {
    throw new Error('Invalid webhook URL');
  }
  const target = new URL(value);
  const hostname = target.hostname.toLowerCase();
  if (target.protocol !== 'https:' || target.username || target.password || target.hash
      || (target.port && target.port !== '443') || net.isIP(hostname) !== 0
      || !config.WEBHOOK_ALLOWED_HOSTS.has(hostname)) {
    throw new Error('Webhook URL is not allowed');
  }

  // Resolve every time, at registration and delivery, to reduce DNS rebinding risk.
  const addresses = await webhookDnsLookup(hostname, { all: true, verbatim: true });
  if (!addresses.length || addresses.some((entry) => !isPublicAddress(entry.address))) {
    throw new Error('Webhook hostname resolves to a non-public address');
  }
  return { target, address: addresses[0].address, family: addresses[0].family };
}

function createPinnedAgent(target, resolved) {
  return new https.Agent({
    keepAlive: false,
    lookup: (hostname, options, callback) => {
      if (hostname.toLowerCase() !== target.hostname.toLowerCase()) {
        return callback(new Error('Unexpected webhook hostname'));
      }
      if (options && typeof options === 'object' && options.all) {
        return callback(null, [{ address: resolved.address, family: resolved.family }]);
      }
      return callback(null, resolved.address, resolved.family);
    },
  });
}

app.use(['/webhooks', '/notify'], requireServiceKey);

app.post('/webhooks', async (req, res, next) => {
  try {
    const { url, events, metadata } = req.body || {};
    let resolved;
    try {
      resolved = await resolveAllowedWebhook(url);
    } catch {
      return res.status(400).json({
        error: 'url must be HTTPS, use an allowlisted hostname, and resolve only to public IP addresses',
      });
    }

    if (!Array.isArray(events) || events.length === 0 || events.length > ALLOWED_EVENTS.size
        || !events.every((event) => typeof event === 'string' && ALLOWED_EVENTS.has(event))
        || new Set(events).size !== events.length) {
      return res.status(400).json({ error: 'events must contain unique supported VulnTracker event names' });
    }
    if (metadata !== undefined && (metadata === null || typeof metadata !== 'object' || Array.isArray(metadata))) {
      return res.status(400).json({ error: 'metadata must be a JSON object' });
    }

    const webhook = {
      id: uuidv4(),
      url: resolved.target.toString(),
      events,
      metadata: metadata ? Object.fromEntries(Object.entries(metadata).slice(0, 20)) : {},
      createdAt: new Date().toISOString(),
    };
    const saved = await store.add(webhook);
    return res.status(201).json(saved);
  } catch (error) {
    return next(error);
  }
});

app.get('/webhooks', async (req, res, next) => {
  try {
    const webhooks = await store.list();
    return res.json({ webhooks, count: webhooks.length });
  } catch (error) {
    return next(error);
  }
});

app.delete('/webhooks/:id', async (req, res, next) => {
  try {
    const removed = await store.remove(req.params.id);
    if (!removed) return res.status(404).json({ error: 'Webhook not found' });
    return res.status(204).send();
  } catch (error) {
    return next(error);
  }
});

app.post('/notify', async (req, res, next) => {
  try {
    const { event, payload } = req.body || {};
    if (typeof event !== 'string' || !ALLOWED_EVENTS.has(event) || payload === undefined || payload === null
        || typeof payload !== 'object' || Array.isArray(payload)) {
      return res.status(400).json({ error: 'A supported event and object payload are required' });
    }

    const matching = await store.findForEvent(event);
    const results = await Promise.all(matching.map(async (webhook) => {
      try {
        const resolved = await resolveAllowedWebhook(webhook.url);
        const httpsAgent = createPinnedAgent(resolved.target, resolved);
        return await dispatch(webhook, { event, payload, timestamp: new Date().toISOString() }, httpsAgent);
      } catch {
        return { webhookId: webhook.id, success: false, error: 'Webhook destination validation failed' };
      }
    }));
    return res.json({ event, dispatched: matching.length, results });
  } catch (error) {
    return next(error);
  }
});

app.get('/health', async (req, res) => {
  if (!(await store.health())) {
    return res.status(503).json({ status: 'unavailable', service: 'vulntracker-notify' });
  }
  return res.json({ status: 'ok', service: 'vulntracker-notify' });
});

app.use((error, req, res, next) => {
  console.error('Notification service request failed:', error && error.name ? error.name : 'Error');
  if (res.headersSent) return next(error);
  return res.status(error && error.status === 413 ? 413 : 500).json({
    error: error && error.status === 413 ? 'Request body too large' : 'Internal server error',
  });
});

async function start() {
  await store.initialize();
  const server = app.listen(config.PORT, () => console.log('Notification service listening'));
  const shutdown = async () => {
    server.close(async () => {
      await store.close();
      process.exit(0);
    });
  };
  process.once('SIGTERM', shutdown);
  process.once('SIGINT', shutdown);
}

if (require.main === module) {
  start().catch((error) => {
    console.error('Notification service startup failed:', error && error.name ? error.name : 'Error');
    process.exit(1);
  });
}

// A deterministic resolver hook keeps the SSRF regression tests independent of public DNS.
app.setWebhookDnsLookupForTests = (lookup) => { webhookDnsLookup = lookup; };
app.isPublicWebhookAddress = isPublicAddress;

module.exports = app;
