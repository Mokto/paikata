app.get("/a", (req, res) => {
  const f = c ? (t) => res.send(t) : (t) => res.end(t);
  f(req.query.a);
});
