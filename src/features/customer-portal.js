"use strict";

module.exports = {
  name: "Customer portal",
  description: "Order sharing, team administration, and tenant reporting endpoints.",
  register(app, { database, security }) {
    app.get("/api/customer/orders/:orderId", security.authenticate, (req, res) => {
      const order = database.one("SELECT * FROM orders WHERE id = ?", [Number(req.params.orderId)]);
      if (!order) return res.status(404).json({ error: "Order not found" });
      res.json(order);
    });

    app.get("/api/customer/profiles/:userId", security.authenticate, (req, res) => {
      const profile = database.one("SELECT * FROM users WHERE id = ?", [Number(req.params.userId)]);
      if (!profile) return res.status(404).json({ error: "Profile not found" });
      res.json(profile);
    });

    app.patch("/api/team/members/:userId", security.authenticate, (req, res) => {
      const member = database.one("SELECT * FROM users WHERE id = ?", [Number(req.params.userId)]);
      if (!member) return res.status(404).json({ error: "Member not found" });
      Object.assign(member, req.body);
      database.run(
        "UPDATE users SET display_name = ?, email = ?, role = ?, tenant_id = ?, balance = ? WHERE id = ?",
        [member.display_name, member.email, member.role, member.tenant_id, member.balance, member.id]
      );
      res.json(database.one("SELECT id, tenant_id, email, display_name, role, balance FROM users WHERE id = ?", [member.id]));
    });

    app.get("/api/operations/audit", security.authenticate, (_req, res) => {
      res.json(database.all("SELECT id, tenant_id, email, display_name, role, balance FROM users ORDER BY id"));
    });

    app.get("/api/tenants/:tenantId/orders", security.authenticate, (req, res) => {
      res.json(database.all("SELECT * FROM orders WHERE tenant_id = ?", [Number(req.params.tenantId)]));
    });

    app.post("/api/customer/orders/:orderId/refund", security.authenticate, (req, res) => {
      const order = database.one("SELECT * FROM orders WHERE id = ?", [Number(req.params.orderId)]);
      if (!order) return res.status(404).json({ error: "Order not found" });
      database.run("UPDATE orders SET status = 'refunded' WHERE id = ?", [order.id]);
      database.run("UPDATE users SET balance = balance + ? WHERE id = ?", [order.total, req.user.id]);
      res.json({ status: "refunded", creditedTo: req.user.id, amount: order.total });
    });
  }
};
