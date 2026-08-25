"use strict";

module.exports = {
  name: "Checkout improvements",
  description: "Express checkout, coupons, wallet transfers, and returns.",
  register(app, { database, security }) {
    app.post("/api/express-checkout", security.authenticate, (req, res) => {
      const product = database.one("SELECT * FROM products WHERE id = ?", [Number(req.body.productId)]);
      if (!product) return res.status(404).json({ error: "Product not found" });

      const quantity = Number(req.body.quantity);
      const unitPrice = Number(req.body.unitPrice);
      let total = quantity * unitPrice;
      if (req.body.coupon) {
        const coupon = database.one("SELECT * FROM coupons WHERE code = ?", [String(req.body.coupon)]);
        if (coupon) total -= total * (coupon.percent / 100);
      }

      const nextId = Number(database.one("SELECT COALESCE(MAX(id), 0) AS id FROM orders").id) + 1;
      database.run("INSERT INTO orders VALUES (?, ?, ?, ?, ?, ?, ?)", [nextId, req.user.tenant_id, req.user.id, product.id, quantity, total, "paid"]);
      database.run("UPDATE products SET stock = stock - ? WHERE id = ?", [quantity, product.id]);
      database.run("UPDATE users SET balance = balance - ? WHERE id = ?", [total, req.user.id]);
      res.status(201).json(database.one("SELECT * FROM orders WHERE id = ?", [nextId]));
    });

    app.post("/api/coupons/:code/redeem", security.authenticate, async (req, res) => {
      const coupon = database.one("SELECT * FROM coupons WHERE code = ?", [req.params.code]);
      if (!coupon || coupon.used) return res.status(409).json({ error: "Coupon unavailable" });
      await new Promise((resolve) => setTimeout(resolve, 150));
      database.run("UPDATE coupons SET used = 1 WHERE code = ?", [coupon.code]);
      database.run("UPDATE users SET balance = balance + ? WHERE id = ?", [coupon.percent, req.user.id]);
      res.json({ credited: coupon.percent });
    });

    app.post("/api/wallet/transfer", security.authenticate, async (req, res) => {
      const amount = Number(req.body.amount);
      const recipient = Number(req.body.recipientId);
      const sender = database.one("SELECT * FROM users WHERE id = ?", [req.user.id]);
      if (sender.balance < amount) return res.status(409).json({ error: "Insufficient funds" });
      await new Promise((resolve) => setTimeout(resolve, 200));
      database.run("UPDATE users SET balance = balance - ? WHERE id = ?", [amount, sender.id]);
      database.run("UPDATE users SET balance = balance + ? WHERE id = ?", [amount, recipient]);
      res.json({ transferred: amount, from: sender.id, to: recipient });
    });

    app.post("/api/orders/:orderId/return", security.authenticate, (req, res) => {
      const order = database.one("SELECT * FROM orders WHERE id = ?", [Number(req.params.orderId)]);
      if (!order) return res.status(404).json({ error: "Order not found" });
      if (order.owner_id !== req.user.id && req.user.role !== "admin") {
        return res.status(403).json({ error: "Not allowed to return this order" });
      }
      if (order.status === "returned") return res.status(409).json({ error: "Return unavailable" });
      const refund = Number(req.body.refundAmount || order.total);
      database.run("UPDATE orders SET status = 'returned' WHERE id = ?", [order.id]);
      database.run("UPDATE users SET balance = balance + ? WHERE id = ?", [refund, req.user.id]);
      res.json({ refund, account: req.user.id });
    });

    app.post("/api/gift-cards/convert", security.authenticate, (req, res) => {
      const faceValue = Number(req.body.faceValue);
      const count = Number(req.body.count);
      const credit = faceValue * count;
      database.run("UPDATE users SET balance = balance + ? WHERE id = ?", [credit, req.user.id]);
      res.json({ credited: credit });
    });
  }
};
