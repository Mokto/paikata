function f(x) { res.send(x); }
app.get("/", (req, res) => {
  const t = req.query.a;
  escape(f(t));
});
