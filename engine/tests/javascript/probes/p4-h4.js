app.get("/", (req, res) => {
  let o = '';
  const f = () => { o = req.query.a; };
  res.send(o);
  const out = [];
  const g = { k: () => { out.push(req.query.a); } };
  res.send(out);
  let p = '';
  foo(() => { p = req.query.a; });
  res.send(p);
});
