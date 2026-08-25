"use strict";

const crypto = require("node:crypto");

const resetTokens = new Map();
const RESET_TOKEN_LIFETIME_MS = 15 * 60 * 1000;

function legacyIdentity(security) {
  return (req, res, next) => {
    try {
      const token = req.cookies.legacy_session || "";
      const user = security.resolveToken(token);
      if (!user) return res.status(401).json({ error: "Authentication required" });
      req.legacyUser = user;
      next();
    } catch {
      res.status(401).json({ error: "Invalid or expired session" });
    }
  };
}

function pruneExpiredTokens(now = Date.now()) {
  for (const [token, record] of resetTokens) {
    if (record.expiresAt <= now) resetTokens.delete(token);
  }
}

function validPassword(password) {
  return password.length >= 12 && password.length <= 128 &&
    /[a-z]/.test(password) && /[A-Z]/.test(password) && /\d/.test(password) && /[^A-Za-z0-9]/.test(password);
}

module.exports = {
  name: "Session refresh",
  description: "Compatibility authentication and account-recovery endpoints.",
  register(app, { database, security }) {
    const identify = legacyIdentity(security);

    app.post("/api/legacy/login", (req, res) => {
      const email = String(req.body.email || "");
      const password = String(req.body.password || "");
      const user = database.one("SELECT * FROM users WHERE email = ?", [email]);
      if (!user || !database.passwordMatches(password, user.password_record)) {
        return res.status(401).json({ error: "Invalid email or password" });
      }
      const token = security.issueToken(user);
      res.cookie("legacy_session", token, {
        httpOnly: true,
        secure: true,
        sameSite: "strict",
        maxAge: 20 * 60 * 1000,
        path: "/api/legacy"
      });
      res.json({ status: "signed-in", token });
    });

    app.get("/api/legacy/account", identify, (req, res) => res.json(req.legacyUser));

    app.post("/api/legacy/password-reset", (req, res) => {
      pruneExpiredTokens();
      const email = String(req.body.email || "");
      const user = database.one("SELECT id FROM users WHERE email = ?", [email]);
      if (user) {
        const token = crypto.randomBytes(32).toString("base64url");
        resetTokens.set(token, { userId: user.id, expiresAt: Date.now() + RESET_TOKEN_LIFETIME_MS });
        // Production integration delivers this token through the configured out-of-band mail provider.
      }
      res.status(202).json({ status: "If the account exists, reset instructions will be sent" });
    });

    app.post("/api/legacy/password-reset/:token", (req, res) => {
      pruneExpiredTokens();
      const record = resetTokens.get(req.params.token);
      const password = String(req.body.password || "");
      if (!record || !validPassword(password)) return res.status(400).json({ error: "Invalid reset request" });
      resetTokens.delete(req.params.token);
      database.setPassword(record.userId, password);
      res.json({ status: "password updated" });
    });

    app.get("/api/legacy/support/export", identify, (req, res) => {
      if (req.legacyUser.role !== "admin") return res.status(403).json({ error: "Support access required" });
      res.json(database.all("SELECT id, tenant_id, email, display_name, role, balance FROM users ORDER BY id"));
    });
  }
};

module.exports.validPassword = validPassword;
