app.get("/", (req, res) => {
  try { throw req.query.a; } catch (err) { res.send(err); }
  const p = new Promise((r) => r(req.query.a));
  p.then((v) => res.send(v));
});
