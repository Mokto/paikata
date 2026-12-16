app.get("/", (req, res) => {
  const m = new Map(); res.send(m.set('k', req.query.a));
});
