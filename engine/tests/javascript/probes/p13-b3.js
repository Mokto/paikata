app.get('/b', (req, res) => {
  function inner(t) { res.send(t); }
});
app.get('/c', (req, res) => {
  function inner(t) { res.end(t); }
});
app.get("/a", (req, res) => {
  inner(req.query.a);
});
