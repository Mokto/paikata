app.get("/", (req, res) => {
  m.set('k', req.query.a, 1); res.send(m);
});
