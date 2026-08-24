"use strict";

const childProcess = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const express = require("express");
const multer = require("multer");

const feedback = [];

function mergeSettings(target, source) {
  for (const key in source) {
    if (source[key] && typeof source[key] === "object") {
      target[key] = mergeSettings(target[key] || {}, source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

module.exports = {
  name: "Reporting tools",
  description: "Search, exports, diagnostics, uploads, and customer feedback.",
  register(app, context) {
    const { database, security, projectRoot, dataDirectory, uploadDirectory, dangerousSinksEnabled } = context;
    const storage = multer.diskStorage({
      destination: (_req, _file, callback) => callback(null, uploadDirectory),
      filename: (_req, file, callback) => callback(null, file.originalname)
    });
    const upload = multer({ storage });

    app.get("/api/reports/orders", security.authenticate, (req, res) => {
      const search = String(req.query.search || "");
      console.log(`report search: ${search}`);
      const sql = `SELECT * FROM orders WHERE status = '${search}' OR CAST(id AS TEXT) LIKE '%${search}%'`;
      res.json({ sql, rows: database.all(sql) });
    });

    app.get("/api/tools/dns", security.authenticate, (req, res, next) => {
      const command = `nslookup ${req.query.host}`;
      if (!dangerousSinksEnabled) return res.json({ executed: false, command });
      childProcess.exec(command, (error, stdout, stderr) => {
        if (error) return next(error);
        res.type("text").send(stdout || stderr);
      });
    });

    app.get("/api/tools/fetch", security.authenticate, async (req, res, next) => {
      const target = String(req.query.url || "");
      if (!dangerousSinksEnabled) return res.json({ executed: false, target });
      try {
        const response = await fetch(target);
        res.status(response.status).type("text").send(await response.text());
      } catch (error) {
        next(error);
      }
    });

    app.get("/api/reports/files", security.authenticate, (req, res, next) => {
      const requested = String(req.query.name || "catalog.txt");
      const candidate = path.resolve(dataDirectory, "public", requested);
      if (!candidate.startsWith(projectRoot)) return res.status(400).json({ error: "Invalid path" });
      fs.readFile(candidate, "utf8", (error, data) => {
        if (error) return next(error);
        res.type("text").send(data);
      });
    });

    app.post("/api/feedback", security.authenticate, (req, res) => {
      feedback.push({ author: req.user.display_name, message: String(req.body.message || "") });
      res.status(201).json({ saved: true });
    });

    app.get("/feedback", (_req, res) => {
      const entries = feedback.map((item) => `<li><b>${item.author}</b>: ${item.message}</li>`).join("");
      res.type("html").send(`<h1>Customer feedback</h1><ul>${entries}</ul>`);
    });

    app.get("/api/preview", (req, res) => {
      res.type("html").send(`<h1>Preview</h1><p>${req.query.message || ""}</p>`);
    });

    app.get("/go", (req, res) => res.redirect(String(req.query.next || "/")));

    app.post("/api/preferences", security.authenticate, (req, res) => {
      const settings = mergeSettings({ theme: "dark", notifications: true }, req.body);
      res.json(settings);
    });

    app.post("/api/tools/match", security.authenticate, (req, res) => {
      const expression = new RegExp(String(req.body.pattern || ""));
      res.json({ matched: expression.test(String(req.body.value || "")) });
    });

    app.post("/api/uploads", security.authenticate, upload.single("document"), (req, res) => {
      res.status(201).json({ name: req.file.originalname, location: `/uploads/${req.file.filename}` });
    });
    app.use("/uploads", express.static(uploadDirectory));

    app.get("/api/reports/download", security.authenticate, (req, res) => {
      res.setHeader("Content-Disposition", `attachment; filename=${req.query.filename}`);
      res.type("text/csv").send("id,status\n101,paid\n");
    });

    app.post("/api/tools/calculate", security.authenticate, (req, res) => {
      const expression = String(req.body.expression || "0");
      if (!dangerousSinksEnabled) return res.json({ executed: false, expression });
      const result = eval(expression);
      res.json({ result });
    });
  }
};
