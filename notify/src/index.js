const crypto = require('node:crypto');
const net = require('node:net');
const { URL } = require('node:url');
const express = require('express');
const { v4: uuidv4 } = require('uuid');
const { dispatch } = require('./dispatcher');
const config = require('./config');

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '256kb', strict: true }));

// In-memory webhook registry. A persistent store is required before multi-instance deployment.
const webhooks = new Map();
const ALLOWED_EVENTS = new Set(['scan.created', 'scan.updated']);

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

function isAllowedWebhookUrl(value) {
  if (typeof value !== 'string' || value.length > 2048) return false;
  try {
    const target = new URL(value);
    const hostname = target.hostname.toLowerCase();
    return target.protocol === 'https:'
      && !target.username
      && !target.password
      && !target.hash
      && (!target.port || target.port === '443')
      && net.isIP(hostname) === 0
      && config.WEBHOOK_ALLOWED_HOSTS.has(hostname);
  } catch {
    return false;
  }
}

// Only the health endpoint is public. All webhook control and dispatch routes
// require the shared service key; the API sends it only to this internal service.
app.use(['/webhooks', '/notify'], requireServiceKey);


// Register a webhook endpoint to receive VulnTracker events.
app.post('/webhooks', (req, res) => {
  const { url, events, metadata } = req.body || {};

  if (!isAllowedWebhookUrl(url)) {
    return res.status(400).json({
      error: 'url must be HTTPS and its hostname must be in WEBHOOK_ALLOWED_HOSTS',
    });
  }
  if (!Array.isArray(events) || events.length === 0
      || events.length > ALLOWED_EVENTS.size
      || !events.every((event) => typeof event === 'string' && ALLOWED_EVENTS.has(event))
      || new Set(events).size !== events.length) {
    return res.status(400).json({
      error: 'events must contain unique supported VulnTracker event names',
    });
  }
  if (metadata !== undefined
      && (metadata === null || typeof metadata !== 'object' || Array.isArray(metadata))) {
    return res.status(400).json({ error: 'metadata must be a JSON object' });
  }

  const safeMetadata = metadata
    ? Object.fromEntries(Object.entries(metadata).slice(0, 20))
    : {};
  const webhook = {
    id: uuidv4(),
    url,
    events,
    metadata: safeMetadata,
    createdAt: new Date().toISOString(),
  };

  webhooks.set(webhook.id, webhook);
  return res.status(201).json(webhook);
});


// List all registered webhooks.
app.get('/webhooks', (req, res) => {
  return res.json({ webhooks: Array.from(webhooks.values()), count: webhooks.size });
});


// Delete a webhook registration.
app.delete('/webhooks/:id', (req, res) => {
  if (!webhooks.has(req.params.id)) {
    return res.status(404).json({ error: 'Webhook not found' });
  }
  webhooks.delete(req.params.id);
  return res.status(204).send();
});


// Trigger event notifications — called by the authenticated Python API.
app.post('/notify', async (req, res, next) => {
  try {
    const { event, payload } = req.body || {};
    if (typeof event !== 'string' || !ALLOWED_EVENTS.has(event)
        || payload === undefined || payload === null
        || typeof payload !== 'object' || Array.isArray(payload)) {
      return res.status(400).json({ error: 'A supported event and object payload are required' });
    }

    const matching = Array.from(webhooks.values()).filter((webhook) => webhook.events.includes(event));
    const results = await Promise.all(
      matching.map((webhook) => dispatch(webhook, {
        event,
        payload,
        timestamp: new Date().toISOString(),
      })),
    );

    return res.json({ event, dispatched: matching.length, results });
  } catch (err) {
    return next(err);
  }
});


// Public liveness endpoint.
app.get('/health', (req, res) => {
  return res.json({ status: 'ok', service: 'vulntracker-notify' });
});


// Do not disclose exception messages, request bodies, URLs, or stack traces.
app.use((err, req, res, next) => {
  console.error('Notification service request failed:', err && err.name ? err.name : 'Error');
  if (res.headersSent) return next(err);
  return res.status(err && err.status === 413 ? 413 : 500).json({
    error: err && err.status === 413 ? 'Request body too large' : 'Internal server error',
  });
});

if (require.main === module) {
  app.listen(config.PORT, () => {
    console.log('Notification service listening');
  });
}

module.exports = app;
