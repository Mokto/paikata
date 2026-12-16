app.get("/", (req, res) => {
  m.set('k', req.query.a); res.send(m.get('j'));
});
