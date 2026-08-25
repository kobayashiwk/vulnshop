"use strict";

const crypto = require("node:crypto");
const jwt = require("jsonwebtoken");

function createSecurity(database) {
  const signingKey = crypto.randomBytes(48);

  function issueToken(user) {
    return jwt.sign(
      { sub: String(user.id), tenantId: user.tenant_id, role: user.role },
      signingKey,
      { algorithm: "HS256", expiresIn: "20m", issuer: "vulnshop-local", audience: "vulnshop-ui" }
    );
  }

  function resolveToken(token) {
    const claims = jwt.verify(token, signingKey, {
      algorithms: ["HS256"],
      issuer: "vulnshop-local",
      audience: "vulnshop-ui"
    });
    return database.one(
      "SELECT id, tenant_id, email, display_name, role, balance FROM users WHERE id = ?",
      [Number(claims.sub)]
    );
  }

  function authenticate(req, res, next) {
    const header = req.get("authorization") || "";
    if (!header.startsWith("Bearer ")) return res.status(401).json({ error: "Authentication required" });
    try {
      const user = resolveToken(header.slice(7));
      if (!user) return res.status(401).json({ error: "Unknown account" });
      req.user = user;
      next();
    } catch {
      res.status(401).json({ error: "Invalid or expired token" });
    }
  }

  function requireRole(role) {
    return [authenticate, (req, res, next) => {
      if (req.user.role !== role) return res.status(403).json({ error: "Insufficient privileges" });
      next();
    }];
  }

  return { issueToken, resolveToken, authenticate, requireRole };
}

module.exports = { createSecurity };
