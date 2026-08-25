"use strict";

const dns = require("node:dns").promises;
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const multer = require("multer");

const feedback = [];
const MAX_REMOTE_BYTES = 256 * 1024;

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    "\"": "&quot;",
    "'": "&#39;"
  })[character]);
}

function parseCalculation(source) {
  const input = String(source).trim();
  if (!input || input.length > 128) throw new Error("Invalid expression");
  const tokens = [];
  let position = 0;
  while (position < input.length) {
    const match = input.slice(position).match(/^\s*(?:(\d+(?:\.\d+)?)|([()+\-*/]))/);
    if (!match) throw new Error("Invalid expression");
    tokens.push(match[1] === undefined ? match[2] : Number(match[1]));
    position += match[0].length;
  }

  let index = 0;
  function primary() {
    const token = tokens[index++];
    if (typeof token === "number") return token;
    if (token === "-") return -primary();
    if (token === "+") return primary();
    if (token === "(") {
      const value = expression();
      if (tokens[index++] !== ")") throw new Error("Invalid expression");
      return value;
    }
    throw new Error("Invalid expression");
  }
  function term() {
    let value = primary();
    while (tokens[index] === "*" || tokens[index] === "/") {
      const operator = tokens[index++];
      const operand = primary();
      value = operator === "*" ? value * operand : value / operand;
    }
    return value;
  }
  function expression() {
    let value = term();
    while (tokens[index] === "+" || tokens[index] === "-") {
      const operator = tokens[index++];
      const operand = term();
      value = operator === "+" ? value + operand : value - operand;
    }
    return value;
  }

  const result = expression();
  if (index !== tokens.length || !Number.isFinite(result)) throw new Error("Invalid expression");
  return result;
}

function allowlistedUrl(value, variableName) {
  const allowedHosts = new Set(
    String(process.env[variableName] || "").split(",").map((host) => host.trim().toLowerCase()).filter(Boolean)
  );
  try {
    const url = new URL(value);
    if (url.protocol !== "https:" || url.username || url.password || url.port) return null;
    return allowedHosts.has(url.hostname.toLowerCase()) ? url : null;
  } catch {
    return null;
  }
}

async function limitedText(response) {
  const statedLength = Number(response.headers.get("content-length") || 0);
  if (statedLength > MAX_REMOTE_BYTES) throw new Error("Remote response is too large");
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_REMOTE_BYTES) {
      await reader.cancel();
      throw new Error("Remote response is too large");
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}

module.exports = {
  name: "Reporting tools",
  description: "Search, exports, diagnostics, uploads, and customer feedback.",
  register(app, context) {
    const { database, security, dataDirectory, uploadDirectory } = context;
    fs.mkdirSync(uploadDirectory, { recursive: true });
    const allowedTypes = new Map([
      ["text/plain", ".txt"],
      ["application/pdf", ".pdf"],
      ["image/png", ".png"],
      ["image/jpeg", ".jpg"]
    ]);
    const storage = multer.diskStorage({
      destination: (_req, _file, callback) => callback(null, uploadDirectory),
      filename: (_req, file, callback) => callback(null, `${crypto.randomUUID()}${allowedTypes.get(file.mimetype)}`)
    });
    const upload = multer({
      storage,
      limits: { fileSize: 1024 * 1024, files: 1 },
      fileFilter: (_req, file, callback) => callback(null, allowedTypes.has(file.mimetype))
    });

    app.get("/api/reports/orders", security.authenticate, (req, res) => {
      const search = String(req.query.search || "").slice(0, 100);
      res.json({
        rows: database.all(
          "SELECT * FROM orders WHERE status = ? OR CAST(id AS TEXT) LIKE ?",
          [search, `%${search}%`]
        )
      });
    });

    app.get("/api/tools/dns", security.authenticate, async (req, res, next) => {
      const host = String(req.query.host || "").toLowerCase();
      if (!/^(?=.{1,253}$)(?!localhost$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(host)) {
        return res.status(400).json({ error: "Invalid hostname" });
      }
      try {
        const addresses = await dns.lookup(host, { all: true });
        res.json({ host, addresses: addresses.map(({ address, family }) => ({ address, family })) });
      } catch (error) {
        next(error);
      }
    });

    app.get("/api/tools/fetch", security.authenticate, async (req, res, next) => {
      const target = allowlistedUrl(String(req.query.url || ""), "REPORT_FETCH_HOSTS");
      if (!target) return res.status(400).json({ error: "Remote destination is not allowed" });
      try {
        const response = await fetch(target, { redirect: "manual", signal: AbortSignal.timeout(5000) });
        res.status(response.status).type("text/plain").send(await limitedText(response));
      } catch (error) {
        next(error);
      }
    });

    app.get("/api/reports/files", security.authenticate, (req, res, next) => {
      const requested = String(req.query.name || "catalog.txt");
      const publicDirectory = path.resolve(dataDirectory, "public");
      const candidate = path.resolve(publicDirectory, requested);
      const relative = path.relative(publicDirectory, candidate);
      if (!relative || relative.startsWith("..") || path.isAbsolute(relative) || !/^[\w.-]+\.(?:txt|csv)$/.test(relative)) {
        return res.status(400).json({ error: "Invalid path" });
      }
      fs.lstat(candidate, (statError, stat) => {
        if (statError || !stat.isFile() || stat.isSymbolicLink()) return res.status(404).json({ error: "Report not found" });
        fs.readFile(candidate, "utf8", (error, data) => {
          if (error) return next(error);
          res.type("text/plain").send(data);
        });
      });
    });

    app.post("/api/feedback", security.authenticate, (req, res) => {
      const message = String(req.body.message || "").trim();
      if (!message || message.length > 1000) return res.status(400).json({ error: "Invalid feedback" });
      feedback.push({ author: req.user.display_name, message });
      res.status(201).json({ saved: true });
    });

    app.get("/feedback", (_req, res) => {
      const entries = feedback.map((item) => `<li><b>${escapeHtml(item.author)}</b>: ${escapeHtml(item.message)}</li>`).join("");
      res.type("html").send(`<h1>Customer feedback</h1><ul>${entries}</ul>`);
    });

    app.get("/api/preview", (req, res) => {
      res.type("html").send(`<h1>Preview</h1><p>${escapeHtml(req.query.message || "")}</p>`);
    });

    app.get("/go", (req, res) => {
      const destination = String(req.query.next || "/");
      res.redirect(destination.startsWith("/") && !destination.startsWith("//") ? destination : "/");
    });

    app.post("/api/preferences", security.authenticate, (req, res) => {
      const theme = ["dark", "light", "system"].includes(req.body.theme) ? req.body.theme : "dark";
      const notifications = typeof req.body.notifications === "boolean" ? req.body.notifications : true;
      res.json({ theme, notifications });
    });

    app.post("/api/tools/match", security.authenticate, (req, res) => {
      const pattern = String(req.body.pattern || "");
      const value = String(req.body.value || "");
      if (pattern.length > 100 || value.length > 10000) return res.status(400).json({ error: "Input too long" });
      res.json({ matched: value.includes(pattern) });
    });

    app.post("/api/uploads", security.authenticate, upload.single("document"), (req, res) => {
      if (!req.file) return res.status(400).json({ error: "Unsupported file" });
      res.status(201).json({ name: path.basename(req.file.originalname), id: req.file.filename });
    });

    app.get("/api/uploads/:id", security.authenticate, (req, res) => {
      if (!/^[0-9a-f-]+\.(?:txt|pdf|png|jpg)$/.test(req.params.id)) {
        return res.status(400).json({ error: "Invalid upload id" });
      }
      res.download(path.join(uploadDirectory, req.params.id));
    });

    app.get("/api/reports/download", security.authenticate, (req, res) => {
      const filename = String(req.query.filename || "orders.csv");
      const safeFilename = /^[\w.-]{1,100}\.csv$/.test(filename) ? filename : "orders.csv";
      res.attachment(safeFilename).type("text/csv").send("id,status\n101,paid\n");
    });

    app.post("/api/tools/calculate", security.authenticate, (req, res) => {
      try {
        res.json({ result: parseCalculation(req.body.expression) });
      } catch {
        res.status(400).json({ error: "Invalid expression" });
      }
    });
  }
};

module.exports.escapeHtml = escapeHtml;
module.exports.parseCalculation = parseCalculation;
module.exports.allowlistedUrl = allowlistedUrl;
