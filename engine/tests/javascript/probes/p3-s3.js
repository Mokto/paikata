app.get("/", (req, res) => {
  const t = req.query.a;
  res.send(escape(t) + t);
  res.send(escape(t));
  const u = escape(t);
  res.send(u);
  res.send(escape(req.query.a) + req.query.b);
});
