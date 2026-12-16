app.get('/b', (req, res) => {
  function inner(t) { res.send(t); }
  inner('x');
});
app.get("/a", (req, res) => {
  function inner(t) { res.end(t); }
  inner(req.query.a);
});
