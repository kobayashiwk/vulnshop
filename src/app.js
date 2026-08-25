"use strict";

const fs = require("node:fs");
const path = require("node:path");
const express = require("express");
const cookieParser = require("cookie-parser");
const { createDatabase } = require("./database");
const { createSecurity } = require("./security");

const projectRoot = path.resolve(__dirname, "..");
const featureDirectory = path.join(__dirname, "features");

function page(features) {
  const featureCards = features.length
    ? features.map((feature) => `<li><strong>${feature.name}</strong><br>${feature.description}</li>`).join("")
    : "<li>No optional features are installed on this branch.</li>";
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>VulnShop</title><link rel="stylesheet" href="/app.css"></head>
<body><main><h1>VulnShop</h1><p>Local AppSec demonstration store</p>
<section><h2>Sign in</h2><form id="login"><input id="email" value="alice@example.test" aria-label="Email"><input id="password" value="Alice!123" type="password" aria-label="Password"><button>Sign in</button></form><pre id="loginResult"></pre></section>
<section><h2>Installed features</h2><ul>${featureCards}</ul></section>
<section><h2>Request workbench</h2><p>The bearer token from sign-in is kept only in this page's memory.</p><input id="method" value="GET" aria-label="Method"><input id="url" value="/api/me" aria-label="URL"><textarea id="body" aria-label="JSON body">{}</textarea><button id="send">Send request</button><pre id="result"></pre></section>
</main><script src="/app.js"></script></body></html>`;
}

async function createApp() {
  const database = await createDatabase();
  const security = createSecurity(database);
  const app = express();
  const features = [];

  app.disable("x-powered-by");
  app.use(express.json({ limit: "64kb", strict: true }));
  app.use(express.urlencoded({ extended: false, limit: "32kb" }));
  app.use(cookieParser());
  app.use((req, res, next) => {
    res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    res.setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'");
    next();
  });
  app.use(express.static(path.join(__dirname, "public")));

  app.post("/api/login", (req, res) => {
    const user = database.one("SELECT * FROM users WHERE email = ?", [String(req.body.email || "")]);
    if (!user || !database.passwordMatches(String(req.body.password || ""), user.password_record)) {
      return res.status(401).json({ error: "Invalid email or password" });
    }
    res.json({ token: security.issueToken(user) });
  });

  app.get("/api/me", security.authenticate, (req, res) => res.json(req.user));
  app.get("/api/products", (_req, res) => res.json(database.all("SELECT * FROM products ORDER BY id")));
  app.get("/api/orders/:id", security.authenticate, (req, res) => {
    const order = database.one("SELECT * FROM orders WHERE id = ?", [Number(req.params.id)]);
    if (!order) return res.status(404).json({ error: "Order not found" });
    if (order.owner_id !== req.user.id && req.user.role !== "admin") {
      return res.status(403).json({ error: "Not allowed to view this order" });
    }
    res.json(order);
  });
  app.post("/api/checkout", security.authenticate, (req, res) => {
    const product = database.one("SELECT * FROM products WHERE id = ?", [Number(req.body.productId)]);
    const quantity = Number(req.body.quantity);
    if (!product || !Number.isSafeInteger(quantity) || quantity < 1 || quantity > 10 || product.stock < quantity) {
      return res.status(400).json({ error: "Invalid order" });
    }
    const nextId = Number(database.one("SELECT COALESCE(MAX(id), 0) AS id FROM orders").id) + 1;
    database.run("INSERT INTO orders VALUES (?, ?, ?, ?, ?, ?, ?)", [nextId, req.user.tenant_id, req.user.id, product.id, quantity, product.price * quantity, "paid"]);
    database.run("UPDATE products SET stock = stock - ? WHERE id = ?", [quantity, product.id]);
    res.status(201).json(database.one("SELECT * FROM orders WHERE id = ?", [nextId]));
  });

  const context = {
    database,
    security,
    projectRoot,
    dataDirectory: path.join(projectRoot, "data"),
    uploadDirectory: path.join(projectRoot, "uploads"),
    dangerousSinksEnabled: process.env.ENABLE_DANGEROUS_SINKS === "true"
  };

  for (const filename of fs.readdirSync(featureDirectory).filter((name) => name.endsWith(".js")).sort()) {
    const feature = require(path.join(featureDirectory, filename));
    feature.register(app, context);
    features.push({ name: feature.name, description: feature.description });
  }

  app.get("/health", (_req, res) => res.json({ status: "ok", features: features.length }));
  app.get("/", (_req, res) => res.type("html").send(page(features)));
  app.use((err, _req, res, _next) => {
    console.error("Request failed", err.message);
    res.status(500).json({ error: "Request failed" });
  });

  return app;
}

async function start() {
  const app = await createApp();
  const host = process.env.HOST || "127.0.0.1";
  const port = Number(process.env.PORT || 3000);
  if (!["127.0.0.1", "localhost", "::1"].includes(host)) {
    throw new Error("VulnShop must remain bound to a loopback address");
  }
  app.listen(port, host, () => console.log(`VulnShop running at http://${host}:${port}`));
}

if (require.main === module) {
  start().catch((error) => {
    console.error(error);
    process.exitCode = 1;
  });
}

module.exports = { createApp, start };
