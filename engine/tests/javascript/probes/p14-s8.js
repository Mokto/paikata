app.get("/", (req, res) => {
  m.append('k', req.query.a); res.send(m);
});
