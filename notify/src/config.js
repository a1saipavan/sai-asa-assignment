const allowedWebhookHosts = (process.env.WEBHOOK_ALLOWED_HOSTS || "")
  .split(",")
  .map((host) => host.trim().toLowerCase())
  .filter(Boolean);

module.exports = {
  PORT: Number(process.env.PORT || 3001),
  SERVICE_KEY: process.env.SERVICE_KEY || "",
  WEBHOOK_ALLOWED_HOSTS: new Set(allowedWebhookHosts),
  NOTIFY_DATABASE_URL: process.env.NOTIFY_DATABASE_URL || "",
  NOTIFY_DATABASE_URL: process.env.NOTIFY_DATABASE_URL || "",
  NODE_ENV: process.env.NODE_ENV || "development",
  RETRY_ATTEMPTS: 3,
  TIMEOUT_MS: 5000,
};
