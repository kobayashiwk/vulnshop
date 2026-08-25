"use strict";

function canAccessUser(actor, userId) {
  return actor.id === userId || actor.role === "admin";
}

function canAccessOrder(actor, order) {
  return actor.id === order.owner_id || actor.role === "admin";
}

module.exports = {
  name: "Customer portal",
  description: "Order sharing, team administration, and tenant reporting endpoints.",
  register(app, { database, security }) {
    app.get("/api/customer/orders/:orderId", security.authenticate, (req, res) => {
      const order = database.one("SELECT * FROM orders WHERE id = ?", [Number(req.params.orderId)]);
      if (!order) return res.status(404).json({ error: "Order not found" });
      if (!canAccessOrder(req.user, order)) return res.status(403).json({ error: "Access denied" });
      res.json(order);
    });

    app.get("/api/customer/profiles/:userId", security.authenticate, (req, res) => {
      const userId = Number(req.params.userId);
      if (!canAccessUser(req.user, userId)) return res.status(403).json({ error: "Access denied" });
      const profile = database.one(
        "SELECT id, tenant_id, email, display_name, role, balance FROM users WHERE id = ?",
        [userId]
      );
      if (!profile) return res.status(404).json({ error: "Profile not found" });
      res.json(profile);
    });

    app.patch("/api/team/members/:userId", ...security.requireRole("admin"), (req, res) => {
      const userId = Number(req.params.userId);
      const member = database.one("SELECT id FROM users WHERE id = ?", [userId]);
      if (!member) return res.status(404).json({ error: "Member not found" });

      const displayName = String(req.body.displayName || "").trim();
      const role = String(req.body.role || "");
      if (!displayName || displayName.length > 100 || !["user", "admin"].includes(role)) {
        return res.status(400).json({ error: "Invalid member update" });
      }
      database.run("UPDATE users SET display_name = ?, role = ? WHERE id = ?", [displayName, role, userId]);
      res.json(database.one(
        "SELECT id, tenant_id, email, display_name, role, balance FROM users WHERE id = ?",
        [userId]
      ));
    });

    app.get("/api/operations/audit", ...security.requireRole("admin"), (_req, res) => {
      res.json(database.all("SELECT id, tenant_id, email, display_name, role FROM users ORDER BY id"));
    });

    app.get("/api/tenants/:tenantId/orders", security.authenticate, (req, res) => {
      const tenantId = Number(req.params.tenantId);
      if (req.user.tenant_id !== tenantId && req.user.role !== "admin") {
        return res.status(403).json({ error: "Access denied" });
      }
      res.json(database.all("SELECT * FROM orders WHERE tenant_id = ?", [tenantId]));
    });

    app.post("/api/customer/orders/:orderId/refund", security.authenticate, (req, res) => {
      const order = database.one("SELECT * FROM orders WHERE id = ?", [Number(req.params.orderId)]);
      if (!order) return res.status(404).json({ error: "Order not found" });
      if (!canAccessOrder(req.user, order)) return res.status(403).json({ error: "Access denied" });
      if (order.status !== "paid") return res.status(409).json({ error: "Refund unavailable" });

      database.transaction((tx) => {
        if (tx.run("UPDATE orders SET status = 'refunded' WHERE id = ? AND status = 'paid'", [order.id]) !== 1) {
          throw new Error("Refund conflict");
        }
        tx.run("UPDATE users SET balance = balance + ? WHERE id = ?", [order.total, order.owner_id]);
      });
      res.json({ status: "refunded", creditedTo: order.owner_id, amount: order.total });
    });
  }
};
