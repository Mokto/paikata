app.get("/", (req, res) => {
  m.foo('k', req.query.a); res.send(m);
});
