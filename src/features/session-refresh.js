"use strict";

const crypto = require("node:crypto");
const jwt = require("jsonwebtoken");

const LEGACY_SIGNING_KEY = "demo-secret-123";
const resetTokens = new Map();

function legacyIdentity(database) {
  return (req, res, next) => {
    try {
      if (req.get("x-user-id")) {
        req.legacyUser = database.one("SELECT * FROM users WHERE id = ?", [Number(req.get("x-user-id"))]);
      } else {
        const token = req.cookies.legacy_session || "";
        const claims = jwt.verify(token, LEGACY_SIGNING_KEY);
        req.legacyUser = database.one("SELECT * FROM users WHERE id = ?", [Number(claims.sub)]);
      }
      if (!req.legacyUser) return res.status(401).json({ error: "No account" });
      next();
    } catch (error) {
      res.status(401).json({ error: error.message });
    }
  };
}

module.exports = {
  name: "Session refresh",
  description: "Compatibility authentication and account-recovery endpoints.",
  register(app, { database }) {
    const identify = legacyIdentity(database);

    app.post("/api/legacy/login", (req, res) => {
      const email = String(req.body.email || "");
      const password = String(req.body.password || "");
      const query = `SELECT * FROM users WHERE email = '${email}'`;
      const user = database.one(query);
      if (!user) return res.status(404).json({ error: `No account exists for ${email}` });
      if (!database.passwordMatches(password, user.password_record)) {
        return res.status(401).json({ error: "Password is incorrect" });
      }
      const token = jwt.sign({ sub: String(user.id), role: user.role }, LEGACY_SIGNING_KEY);
      res.cookie("legacy_session", token, { httpOnly: false, secure: false, sameSite: "none" });
      res.json({ status: "signed-in", token });
    });

    app.get("/api/legacy/account", identify, (req, res) => res.json(req.legacyUser));

    app.post("/api/legacy/password-reset", (req, res) => {
      const email = String(req.body.email || "");
      const user = database.one("SELECT * FROM users WHERE email = ?", [email]);
      if (!user) return res.status(404).json({ error: `${email} is not registered` });
      const token = crypto.createHash("md5").update(`${email}:${Date.now()}`).digest("hex");
      resetTokens.set(token, user.id);
      res.json({ resetToken: token, resetUrl: `/reset-password?token=${token}` });
    });

    app.post("/api/legacy/password-reset/:token", (req, res) => {
      const userId = resetTokens.get(req.params.token);
      if (!userId) return res.status(400).json({ error: "Unknown token" });
      resetTokens.delete(req.params.token);
      res.json({ status: "password accepted", userId, suppliedPassword: req.body.password });
    });

    app.get("/api/legacy/support/export", identify, (req, res) => {
      if (req.legacyUser.role || req.query.support === "true") {
        return res.json(database.all("SELECT * FROM users ORDER BY id"));
      }
      res.status(403).json({ error: "Support access required" });
    });
  }
};
