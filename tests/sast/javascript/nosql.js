const express = require('express');
const User = require('./models/user');
const app = express();

app.post('/login', async (req, res) => {
  // ruleid: node-nosql-injection
  const user = await User.findOne({ username: req.body.username, password: req.body.password });
  // ruleid: node-nosql-injection
  const same = await db.collection('users').find(req.query).toArray();
  // ok: node-nosql-injection
  const typed = await User.findOne({ username: String(req.body.username) });
  // ok: node-nosql-injection
  const byId = await User.findById(req.params.id);
  // ok: node-nosql-injection
  const validated = await User.find(schema.parse(req.body));
  // ruleid: node-nosql-injection
  await Order.find({ $where: 'this.owner == "' + req.query.owner + '"' });
  // ok: node-nosql-injection
  const found = list.find((item) => item.id === req.params.id);
  // ruleid: node-nosql-injection
  await db.reviews.update({ _id: req.body.id }, { $set: { message: String(req.body.message) } });
  // ok: node-nosql-injection
  const card = await Card.findOne({ where: { id: req.params.id, UserId: req.body.UserId } });
  res.json({ user, same, typed, byId, validated, found, card });
});

app.post('/reviews', async (req, res) => {
  const id = req.body.id;
  if (typeof id !== 'string') {
    return res.status(400).end();
  }
  // ok: node-nosql-injection
  await db.reviews.update({ _id: id }, { $set: { seen: true } });
  if (typeof req.body.review !== 'string') {
    return res.status(400).end();
  }
  // Taint is not cleared for a checked request field path, only for a local variable.
  // todook: node-nosql-injection
  await db.reviews.findOne({ _id: req.body.review });
  // ruleid: node-nosql-injection
  await db.reviews.deleteMany({ author: req.body.author });
  res.end();
});
