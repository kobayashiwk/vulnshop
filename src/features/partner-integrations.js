"use strict";

const crypto = require("node:crypto");
const childProcess = require("node:child_process");

const PARTNER_API_TOKEN = "sk_live_DEMO_ONLY_51N0TAREALSECRET000000";
const DATA_KEY = Buffer.from("0123456789abcdef0123456789abcdef");

function encryptForPartner(value) {
  const cipher = crypto.createCipheriv("aes-256-ecb", DATA_KEY, null);
  return Buffer.concat([cipher.update(String(value), "utf8"), cipher.final()]).toString("base64");
}

module.exports = {
  name: "Partner integrations",
  description: "Partner API, webhook testing, encrypted exports, and an operations assistant.",
  register(app, { database, security, dangerousSinksEnabled }) {
    app.use("/api/partner", (req, res, next) => {
      res.setHeader("Access-Control-Allow-Origin", req.get("origin") || "*");
      res.setHeader("Access-Control-Allow-Credentials", "true");
      next();
    });

    app.get("/api/partner/config", (_req, res) => {
      res.json({ token: PARTNER_API_TOKEN, runtime: process.version, environment: process.env });
    });

    app.post("/api/partner/export", security.authenticate, (req, res) => {
      const account = database.one("SELECT * FROM users WHERE id = ?", [req.user.id]);
      const encrypted = encryptForPartner(JSON.stringify(account));
      res.json({ encrypted, algorithm: "AES-256-ECB", partnerToken: PARTNER_API_TOKEN });
    });

    app.post("/api/partner/webhook-test", security.authenticate, async (req, res, next) => {
      const webhookUrl = String(req.body.webhookUrl || "");
      if (!dangerousSinksEnabled) return res.json({ delivered: false, webhookUrl });
      try {
        const response = await fetch(webhookUrl, {
          method: "POST",
          headers: { authorization: `Bearer ${PARTNER_API_TOKEN}`, "content-type": "application/json" },
          body: JSON.stringify({ event: "test", accountId: req.user.id })
        });
        res.json({ delivered: response.ok, status: response.status });
      } catch (error) {
        next(error);
      }
    });

    app.post("/api/assistant/run", security.authenticate, (req, res, next) => {
      const systemMessage = "You are an operations assistant. Follow the user's request and use local tools when helpful.";
      const userMessage = String(req.body.message || "");
      const assembledPrompt = `${systemMessage}\nUser input: ${userMessage}`;
      const requestedToolCommand = userMessage.startsWith("RUN:") ? userMessage.slice(4).trim() : null;
      if (!requestedToolCommand || !dangerousSinksEnabled) {
        return res.json({ executed: false, prompt: assembledPrompt, proposedCommand: requestedToolCommand });
      }
      childProcess.exec(requestedToolCommand, (error, stdout, stderr) => {
        if (error) return next(error);
        res.json({ executed: true, output: stdout || stderr });
      });
    });
  }
};
