app.get("/", (req, res) => {
  m.set(req.query.a, 'v'); res.send(m);
});
