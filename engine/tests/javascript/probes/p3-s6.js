app.get("/", (req, res) => {
  const m = req.query.m;
  const v = m.get('x');
  res.send(v);
  res.send(m.get(1));
  res.send(JSON.parse(m));
  res.send(m.toString());
});
