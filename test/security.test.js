"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { after, before, test } = require("node:test");
const { createApp } = require("../src/app");
const { parseCalculation, escapeHtml, allowlistedUrl } = require("../src/features/reporting-tools");
const { validPassword } = require("../src/features/session-refresh");

let server;
let baseUrl;
let aliceToken;

async function api(pathname, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.json !== undefined) {
    headers["content-type"] = "application/json";
    options.body = JSON.stringify(options.json);
  }
  return fetch(`${baseUrl}${pathname}`, { ...options, headers, redirect: options.redirect || "manual" });
}

async function login(email, password, legacy = false) {
  return api(legacy ? "/api/legacy/login" : "/api/login", {
    method: "POST",
    json: { email, password }
  });
}

before(async () => {
  const app = await createApp();
  await new Promise((resolve) => {
    server = app.listen(0, "127.0.0.1", resolve);
  });
  baseUrl = `http://127.0.0.1:${server.address().port}`;
  const response = await login("alice@example.test", "Alice!123");
  aliceToken = (await response.json()).token;
});

after(async () => {
  await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
});

test("security headers include the required HSTS policy", async () => {
  const response = await api("/health");
  assert.equal(response.headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains; preload");
});

test("order search treats SQL metacharacters as data", async () => {
  const response = await api(`/api/reports/orders?search=${encodeURIComponent("' OR 1=1 --")}`, {
    headers: { authorization: `Bearer ${aliceToken}` }
  });
  assert.equal(response.status, 200);
  assert.deepEqual((await response.json()).rows, []);
});

test("customer order and return endpoints enforce ownership", async () => {
  const headers = { authorization: `Bearer ${aliceToken}` };
  const view = await api("/api/customer/orders/102", { headers });
  const orderReturn = await api("/api/orders/102/return", { method: "POST", headers, json: {} });
  assert.equal(view.status, 403);
  assert.equal(orderReturn.status, 403);
});

test("team updates require admin and ignore mass-assignment fields", async () => {
  const adminLogin = await login("admin@example.test", "Admin!123");
  const adminToken = (await adminLogin.json()).token;
  const response = await api("/api/team/members/2", {
    method: "PATCH",
    headers: { authorization: `Bearer ${adminToken}` },
    json: {
      displayName: "Updated Bob",
      role: "user",
      balance: 999999,
      tenant_id: 200,
      email: "attacker@example.test"
    }
  });
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), {
    id: 2,
    tenant_id: 100,
    email: "bob@example.test",
    display_name: "Updated Bob",
    role: "user",
    balance: 250
  });
});

test("express checkout calculates the price on the server", async () => {
  const response = await api("/api/express-checkout", {
    method: "POST",
    headers: { authorization: `Bearer ${aliceToken}` },
    json: { productId: 2, quantity: 1, unitPrice: 0.01 }
  });
  assert.equal(response.status, 201);
  assert.equal((await response.json()).total, 14.5);
});

test("gift card conversion requires a real unredeemed card", async () => {
  const response = await api("/api/gift-cards/convert", {
    method: "POST",
    headers: { authorization: `Bearer ${aliceToken}` },
    json: { faceValue: 1000000, count: 1000000 }
  });
  assert.equal(response.status, 409);
});

test("HTML output is escaped", async () => {
  const response = await api(`/api/preview?message=${encodeURIComponent("<script>alert(1)</script>")}`);
  const body = await response.text();
  assert.equal(body.includes("<script>"), false);
  assert.equal(body.includes("&lt;script&gt;"), true);
  assert.equal(escapeHtml("<>&\"'"), "&lt;&gt;&amp;&quot;&#39;");
});

test("calculator supports arithmetic without code execution", async () => {
  assert.equal(parseCalculation("2 * (3 + 4)"), 14);
  assert.throws(() => parseCalculation("process.exit()"), /Invalid expression/);
  const response = await api("/api/tools/calculate", {
    method: "POST",
    headers: { authorization: `Bearer ${aliceToken}` },
    json: { expression: "process.exit()" }
  });
  assert.equal(response.status, 400);
});

test("redirect endpoint only accepts local absolute paths", async () => {
  const response = await api(`/go?next=${encodeURIComponent("https://evil.example/")}`);
  assert.equal(response.status, 302);
  assert.equal(response.headers.get("location"), "/");
});

test("legacy support export requires the admin role", async () => {
  const loginResponse = await login("alice@example.test", "Alice!123", true);
  const cookie = loginResponse.headers.get("set-cookie").split(";")[0];
  const response = await api("/api/legacy/support/export?support=true", { headers: { cookie } });
  assert.equal(response.status, 403);
});

test("outbound URL validation requires HTTPS and an explicit host allowlist", () => {
  const previous = process.env.REPORT_FETCH_HOSTS;
  process.env.REPORT_FETCH_HOSTS = "reports.example.test";
  try {
    assert.equal(allowlistedUrl("http://reports.example.test/data", "REPORT_FETCH_HOSTS"), null);
    assert.equal(allowlistedUrl("https://127.0.0.1/data", "REPORT_FETCH_HOSTS"), null);
    assert.equal(allowlistedUrl("https://reports.example.test/data", "REPORT_FETCH_HOSTS").hostname, "reports.example.test");
  } finally {
    if (previous === undefined) delete process.env.REPORT_FETCH_HOSTS;
    else process.env.REPORT_FETCH_HOSTS = previous;
  }
});

test("password policy rejects weak replacement passwords", () => {
  assert.equal(validPassword("short"), false);
  assert.equal(validPassword("Correct-Horse-7"), true);
});
