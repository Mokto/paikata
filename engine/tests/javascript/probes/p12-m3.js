app.get("/", (req, res) => {
  const m = new Map(); m.set(req.query.a); res.send(m);
});
