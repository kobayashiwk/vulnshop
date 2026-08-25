"use strict";

const crypto = require("node:crypto");

function partnerConfiguration() {
  const token = process.env.PARTNER_API_TOKEN || "";
  const key = Buffer.from(process.env.PARTNER_DATA_KEY || "", "base64");
  return { token, key, ready: token.length >= 24 && key.length === 32 };
}

function encryptForPartner(value, key) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(String(value), "utf8"), cipher.final()]);
  return {
    algorithm: "AES-256-GCM",
    ciphertext: ciphertext.toString("base64"),
    iv: iv.toString("base64"),
    authTag: cipher.getAuthTag().toString("base64")
  };
}

function allowedWebhookUrl(value) {
  const allowedHosts = new Set(
    String(process.env.PARTNER_WEBHOOK_HOSTS || "")
      .split(",")
      .map((host) => host.trim().toLowerCase())
      .filter(Boolean)
  );
  try {
    const url = new URL(value);
    if (url.protocol !== "https:" || url.username || url.password || url.port) return null;
    return allowedHosts.has(url.hostname.toLowerCase()) ? url : null;
  } catch {
    return null;
  }
}

module.exports = {
  name: "Partner integrations",
  description: "Partner API, webhook testing, encrypted exports, and an operations assistant.",
  register(app, { database, security }) {
    app.get("/api/partner/config", ...security.requireRole("admin"), (_req, res) => {
      res.json({ configured: partnerConfiguration().ready });
    });

    app.post("/api/partner/export", security.authenticate, (req, res) => {
      const configuration = partnerConfiguration();
      if (!configuration.ready) return res.status(503).json({ error: "Partner integration is not configured" });
      const account = database.one(
        "SELECT id, tenant_id, email, display_name, role, balance FROM users WHERE id = ?",
        [req.user.id]
      );
      res.json(encryptForPartner(JSON.stringify(account), configuration.key));
    });

    app.post("/api/partner/webhook-test", security.authenticate, async (req, res, next) => {
      const configuration = partnerConfiguration();
      if (!configuration.ready) return res.status(503).json({ error: "Partner integration is not configured" });
      const webhookUrl = allowedWebhookUrl(String(req.body.webhookUrl || ""));
      if (!webhookUrl) return res.status(400).json({ error: "Webhook destination is not allowed" });
      try {
        const response = await fetch(webhookUrl, {
          method: "POST",
          redirect: "manual",
          signal: AbortSignal.timeout(5000),
          headers: { authorization: `Bearer ${configuration.token}`, "content-type": "application/json" },
          body: JSON.stringify({ event: "test", accountId: req.user.id })
        });
        res.json({ delivered: response.ok, status: response.status });
      } catch (error) {
        next(error);
      }
    });

    app.post("/api/assistant/run", security.authenticate, (req, res) => {
      const operation = String(req.body.operation || "");
      if (operation === "health") return res.json({ operation, status: "ok" });
      if (operation === "account-summary") {
        return res.json({
          operation,
          account: { id: req.user.id, tenantId: req.user.tenant_id, role: req.user.role }
        });
      }
      res.status(400).json({ error: "Unsupported operation" });
    });
  }
};

module.exports.encryptForPartner = encryptForPartner;
module.exports.allowedWebhookUrl = allowedWebhookUrl;
