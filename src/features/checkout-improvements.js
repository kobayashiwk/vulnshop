"use strict";

const MAX_TRANSFER = 10000;

function validMoney(value) {
  return Number.isFinite(value) && value > 0 && value <= MAX_TRANSFER;
}

module.exports = {
  name: "Checkout improvements",
  description: "Express checkout, coupons, wallet transfers, and returns.",
  register(app, { database, security }) {
    app.post("/api/express-checkout", security.authenticate, (req, res) => {
      const product = database.one("SELECT * FROM products WHERE id = ?", [Number(req.body.productId)]);
      const quantity = Number(req.body.quantity);
      if (!product || !Number.isSafeInteger(quantity) || quantity < 1 || quantity > 10 || product.stock < quantity) {
        return res.status(400).json({ error: "Invalid order" });
      }

      let coupon = null;
      if (req.body.coupon) {
        coupon = database.one(
          "SELECT * FROM coupons WHERE code = ? AND used = 0 AND (owner_id IS NULL OR owner_id = ?)",
          [String(req.body.coupon), req.user.id]
        );
        if (!coupon) return res.status(409).json({ error: "Coupon unavailable" });
      }

      const subtotal = product.price * quantity;
      const total = Number((subtotal * (coupon ? 1 - coupon.percent / 100 : 1)).toFixed(2));
      const account = database.one("SELECT balance FROM users WHERE id = ?", [req.user.id]);
      if (!account || account.balance < total) return res.status(409).json({ error: "Insufficient funds" });

      let nextId;
      database.transaction((tx) => {
        if (tx.run("UPDATE products SET stock = stock - ? WHERE id = ? AND stock >= ?", [quantity, product.id, quantity]) !== 1) {
          throw new Error("Stock conflict");
        }
        if (tx.run("UPDATE users SET balance = balance - ? WHERE id = ? AND balance >= ?", [total, req.user.id, total]) !== 1) {
          throw new Error("Balance conflict");
        }
        if (coupon && tx.run("UPDATE coupons SET used = 1 WHERE code = ? AND used = 0", [coupon.code]) !== 1) {
          throw new Error("Coupon conflict");
        }
        nextId = Number(tx.one("SELECT COALESCE(MAX(id), 0) AS id FROM orders").id) + 1;
        tx.run("INSERT INTO orders VALUES (?, ?, ?, ?, ?, ?, ?)", [
          nextId, req.user.tenant_id, req.user.id, product.id, quantity, total, "paid"
        ]);
      });
      res.status(201).json(database.one("SELECT * FROM orders WHERE id = ?", [nextId]));
    });

    app.post("/api/coupons/:code/redeem", security.authenticate, (req, res) => {
      const coupon = database.one(
        "SELECT * FROM coupons WHERE code = ? AND used = 0 AND (owner_id IS NULL OR owner_id = ?)",
        [String(req.params.code), req.user.id]
      );
      if (!coupon) return res.status(409).json({ error: "Coupon unavailable" });

      database.transaction((tx) => {
        if (tx.run("UPDATE coupons SET used = 1 WHERE code = ? AND used = 0", [coupon.code]) !== 1) {
          throw new Error("Coupon conflict");
        }
        tx.run("UPDATE users SET balance = balance + ? WHERE id = ?", [coupon.percent, req.user.id]);
      });
      res.json({ credited: coupon.percent });
    });

    app.post("/api/wallet/transfer", security.authenticate, (req, res) => {
      const amount = Number(req.body.amount);
      const recipientId = Number(req.body.recipientId);
      if (!validMoney(amount) || !Number.isSafeInteger(recipientId) || recipientId === req.user.id) {
        return res.status(400).json({ error: "Invalid transfer" });
      }
      const recipient = database.one("SELECT id, tenant_id FROM users WHERE id = ?", [recipientId]);
      if (!recipient || recipient.tenant_id !== req.user.tenant_id) {
        return res.status(400).json({ error: "Invalid recipient" });
      }

      try {
        database.transaction((tx) => {
          if (tx.run("UPDATE users SET balance = balance - ? WHERE id = ? AND balance >= ?", [amount, req.user.id, amount]) !== 1) {
            throw new Error("INSUFFICIENT_FUNDS");
          }
          tx.run("UPDATE users SET balance = balance + ? WHERE id = ?", [amount, recipientId]);
        });
      } catch (error) {
        if (error.message === "INSUFFICIENT_FUNDS") return res.status(409).json({ error: "Insufficient funds" });
        throw error;
      }
      res.json({ transferred: amount, from: req.user.id, to: recipientId });
    });

    app.post("/api/orders/:orderId/return", security.authenticate, (req, res) => {
      const order = database.one("SELECT * FROM orders WHERE id = ?", [Number(req.params.orderId)]);
      if (!order) return res.status(404).json({ error: "Order not found" });
      if (order.owner_id !== req.user.id && req.user.role !== "admin") {
        return res.status(403).json({ error: "Access denied" });
      }
      if (order.status !== "paid") return res.status(409).json({ error: "Return unavailable" });

      database.transaction((tx) => {
        if (tx.run("UPDATE orders SET status = 'returned' WHERE id = ? AND status = 'paid'", [order.id]) !== 1) {
          throw new Error("Return conflict");
        }
        tx.run("UPDATE users SET balance = balance + ? WHERE id = ?", [order.total, order.owner_id]);
      });
      res.json({ refund: order.total, account: order.owner_id });
    });

    app.post("/api/gift-cards/convert", security.authenticate, (req, res) => {
      const code = String(req.body.code || "").trim();
      const card = database.one("SELECT code, value FROM gift_cards WHERE code = ? AND redeemed_by IS NULL", [code]);
      if (!card) return res.status(409).json({ error: "Gift card unavailable" });

      database.transaction((tx) => {
        if (tx.run(
          "UPDATE gift_cards SET redeemed_by = ?, redeemed_at = ? WHERE code = ? AND redeemed_by IS NULL",
          [req.user.id, new Date().toISOString(), code]
        ) !== 1) throw new Error("Gift card conflict");
        tx.run("UPDATE users SET balance = balance + ? WHERE id = ?", [card.value, req.user.id]);
      });
      res.json({ credited: card.value });
    });
  }
};
