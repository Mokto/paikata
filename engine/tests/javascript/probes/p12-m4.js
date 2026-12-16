app.get("/", (req, res) => {
  const m = new Map(); m.set('k', req.query.a); const t = m.get('k'); res.send(t);
});
