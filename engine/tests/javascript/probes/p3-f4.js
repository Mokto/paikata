app.get("/", (req, res) => {
  let t = req.query.a;
  t = 'x';
  res.send(t);
  const o = { a: req.query.a };
  res.send(o.b);
  res.send(o.a);
});
