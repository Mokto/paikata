function inner(t) { res.send(t); }
function inner(t) { return t; }
app.get("/a", (req, res) => {
  inner(req.query.a);
});
