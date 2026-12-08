const { Pool } = require("pg");
const config = require("./config");

let pool;
const localWebhooks = new Map();

function mapRow(row) {
  return {
    id: row.id,
    url: row.url,
    events: row.events,
    metadata: row.metadata || {},
    createdAt: new Date(row.created_at).toISOString(),
  };
}

async function initialize() {
  if (!config.NOTIFY_DATABASE_URL) {
    if (config.NODE_ENV === "production") {
      throw new Error("NOTIFY_DATABASE_URL is required in production; refusing to use in-memory webhook storage");
    }
    return;
  }

  pool = new Pool({
    connectionString: config.NOTIFY_DATABASE_URL,
    ssl: { rejectUnauthorized: true },
    max: 10,
    connectionTimeoutMillis: 5000,
    idleTimeoutMillis: 30000,
  });
  pool.on("error", (error) => {
    console.error("Notification database connection error:", error && error.name ? error.name : "Error");
  });

  await pool.query(`
    CREATE TABLE IF NOT EXISTS notify_webhooks (
      id UUID PRIMARY KEY,
      url TEXT NOT NULL,
      events TEXT[] NOT NULL,
      metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  await pool.query(
    "CREATE INDEX IF NOT EXISTS idx_notify_webhooks_events ON notify_webhooks USING GIN (events)"
  );
}

async function add(webhook) {
  if (!pool) {
    localWebhooks.set(webhook.id, webhook);
    return webhook;
  }

  const result = await pool.query(
    `INSERT INTO notify_webhooks (id, url, events, metadata, created_at)
     VALUES ($1, $2, $3, $4::jsonb, $5)
     RETURNING id, url, events, metadata, created_at`,
    [webhook.id, webhook.url, webhook.events, JSON.stringify(webhook.metadata), webhook.createdAt],
  );
  return mapRow(result.rows[0]);
}

async function list() {
  if (!pool) return Array.from(localWebhooks.values());
  const result = await pool.query(
    "SELECT id, url, events, metadata, created_at FROM notify_webhooks ORDER BY created_at DESC"
  );
  return result.rows.map(mapRow);
}

async function remove(id) {
  if (!pool) return localWebhooks.delete(id);
  const result = await pool.query("DELETE FROM notify_webhooks WHERE id = $1", [id]);
  return result.rowCount > 0;
}

async function findForEvent(event) {
  if (!pool) {
    return Array.from(localWebhooks.values()).filter((webhook) => webhook.events.includes(event));
  }
  const result = await pool.query(
    "SELECT id, url, events, metadata, created_at FROM notify_webhooks WHERE $1 = ANY(events)",
    [event],
  );
  return result.rows.map(mapRow);
}

async function health() {
  if (!pool) return config.NODE_ENV !== "production";
  try {
    await pool.query("SELECT 1");
    return true;
  } catch {
    return false;
  }
}

async function close() {
  if (pool) {
    await pool.end();
    pool = undefined;
  }
}

module.exports = { initialize, add, list, remove, findForEvent, health, close };
