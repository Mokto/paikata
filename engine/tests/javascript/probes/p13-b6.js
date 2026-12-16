function inner(t) { return t; }
function inner(t) { return 'c'; }
app.get("/a", (req, res) => {
  res.send(inner(req.query.a));
});
