const allowedWebhookHosts = (process.env.WEBHOOK_ALLOWED_HOSTS || "")
  .split(",")
  .map((host) => host.trim().toLowerCase())
  .filter(Boolean);

module.exports = {
  PORT: Number(process.env.PORT || 3001),
  // Required to accept /notify and webhook administration requests.
  SERVICE_KEY: process.env.SERVICE_KEY || "",
  // Exact hostnames only; empty means outbound webhook registration is disabled.
  WEBHOOK_ALLOWED_HOSTS: new Set(allowedWebhookHosts),
  RETRY_ATTEMPTS: 3,
  TIMEOUT_MS: 5000,
};
