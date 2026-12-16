app.get("/a", (req, res) => {
  function inner(t) { res.send(t); }
  inner(req.query.a);
});
function inner(t) { res.end(t); }
