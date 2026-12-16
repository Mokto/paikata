app.get("/", (req, res) => {
  m.push('k', req.query.a); res.send(m);
});
