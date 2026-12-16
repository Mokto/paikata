app.get("/", (req, res) => {
  const { a, b: { c } } = req.query;
  res.send(c);
  const [x] = req.body.list;
  res.send(x);
  for (const k in req.query) res.send(k);
  for (const v of req.query.l) res.send(v);
});
