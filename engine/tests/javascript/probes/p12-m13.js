app.get("/", (req, res) => {
  m.set('k', 'v'); res.send(m.get(req.query.a));
});
