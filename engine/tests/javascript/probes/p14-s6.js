app.get("/", (req, res) => {
  m.add('k', req.query.a); res.send(m);
});
