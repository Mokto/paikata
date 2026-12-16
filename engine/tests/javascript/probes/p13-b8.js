app.get("/a", (req, res) => {
  res.send(inner(req.query.a));
  function inner(t) { return t; }
});
