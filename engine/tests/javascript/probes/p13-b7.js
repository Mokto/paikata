function inner(t) { return 'c'; }
function inner(t) { return t; }
app.get("/a", (req, res) => {
  res.send(inner(req.query.a));
});
