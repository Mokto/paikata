function f(x) { res.send(x); return x; }
app.get("/", (req, res) => {
  const t = req.query.a;
  const v = escape(f(t));
  res.send(v);
});
