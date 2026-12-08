const axios = require('axios');

async function dispatch(webhook, payload, httpsAgent) {
  for (let attempt = 1; attempt <= 3; attempt += 1) {
    try {
      await axios.post(webhook.url, payload, {
        timeout: 5000,
        maxRedirects: 0,
        proxy: false,
        httpsAgent,
        maxBodyLength: 256 * 1024,
        maxContentLength: 256 * 1024,
        headers: {
          'Content-Type': 'application/json',
        },
      });
      return { webhookId: webhook.id, success: true, attempt };
    } catch (err) {
      // Never return Axios' error text: it may include sensitive request details.
      if (attempt === 3) {
        return {
          webhookId: webhook.id,
          success: false,
          error: 'Webhook delivery failed',
          attempt,
        };
      }
    }
  }
  return { webhookId: webhook.id, success: false, error: 'Webhook delivery failed', attempt: 3 };
}

module.exports = { dispatch };
