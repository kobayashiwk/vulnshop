"use strict";

const crypto = require("node:crypto");
const initSqlJs = require("sql.js");

function passwordRecord(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${hash}`;
}

function passwordMatches(password, record) {
  const [salt, expectedHex] = String(record).split(":");
  const actual = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHex, "hex");
  return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
}

function rows(statement) {
  const result = [];
  while (statement.step()) result.push(statement.getAsObject());
  statement.free();
  return result;
}

async function createDatabase() {
  const SQL = await initSqlJs();
  const db = new SQL.Database();

  db.run(`
    CREATE TABLE users (
      id INTEGER PRIMARY KEY,
      tenant_id INTEGER NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password_record TEXT NOT NULL,
      display_name TEXT NOT NULL,
      role TEXT NOT NULL,
      balance REAL NOT NULL
    );
    CREATE TABLE products (
      id INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      price REAL NOT NULL,
      stock INTEGER NOT NULL
    );
    CREATE TABLE orders (
      id INTEGER PRIMARY KEY,
      tenant_id INTEGER NOT NULL,
      owner_id INTEGER NOT NULL,
      product_id INTEGER NOT NULL,
      quantity INTEGER NOT NULL,
      total REAL NOT NULL,
      status TEXT NOT NULL
    );
    CREATE TABLE coupons (
      code TEXT PRIMARY KEY,
      percent INTEGER NOT NULL,
      owner_id INTEGER,
      used INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE gift_cards (
      code TEXT PRIMARY KEY,
      value REAL NOT NULL,
      redeemed_by INTEGER,
      redeemed_at TEXT
    );
  `);

  const users = [
    [1, 100, "alice@example.test", "Alice!123", "Alice", "user", 500],
    [2, 100, "bob@example.test", "Bob!123", "Bob", "user", 250],
    [3, 200, "carol@example.test", "Carol!123", "Carol", "user", 900],
    [4, 100, "admin@example.test", "Admin!123", "Administrator", "admin", 1000]
  ];
  const insertUser = db.prepare("INSERT INTO users VALUES (?, ?, ?, ?, ?, ?, ?)");
  for (const [id, tenant, email, password, name, role, balance] of users) {
    insertUser.run([id, tenant, email, passwordRecord(password), name, role, balance]);
  }
  insertUser.free();

  db.run("INSERT INTO products VALUES (1, 'Security Key', 49.95, 20), (2, 'Developer Mug', 14.50, 100), (3, 'Audit Notebook', 8.75, 50)");
  db.run("INSERT INTO orders VALUES (101, 100, 1, 1, 1, 49.95, 'paid'), (102, 100, 2, 2, 2, 29.00, 'paid'), (201, 200, 3, 3, 3, 26.25, 'paid')");
  db.run("INSERT INTO coupons VALUES ('ALICE20', 20, 1, 0), ('WELCOME10', 10, NULL, 0)");
  db.run("INSERT INTO gift_cards VALUES ('DEMO-GIFT-25', 25, NULL, NULL)");

  const database = {
    run(sql, parameters = []) {
      db.run(sql, parameters);
      return db.getRowsModified();
    },
    all(sql, parameters = []) {
      const statement = db.prepare(sql);
      statement.bind(parameters);
      return rows(statement);
    },
    one(sql, parameters = []) {
      return this.all(sql, parameters)[0] || null;
    },
    passwordMatches,
    setPassword(userId, password) {
      return this.run("UPDATE users SET password_record = ? WHERE id = ?", [passwordRecord(password), userId]);
    },
    transaction(callback) {
      db.run("BEGIN IMMEDIATE TRANSACTION");
      try {
        const result = callback(this);
        db.run("COMMIT");
        return result;
      } catch (error) {
        db.run("ROLLBACK");
        throw error;
      }
    }
  };
  return database;
}

module.exports = { createDatabase };
