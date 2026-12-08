-- Initial schema for the notification service webhook registry.
-- Apply once to the notification database before starting the service.
CREATE TABLE IF NOT EXISTS notify_webhooks (
    id UUID PRIMARY KEY,
    url TEXT NOT NULL,
    events TEXT[] NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_notify_webhooks_events
    ON notify_webhooks USING GIN (events);
