app.get('/a', (req, res) => {
  function inner(t) { res.send(t); }
  inner(req.query.a);
});
app.get('/b', (req, res) => {
  function inner(t) { res.send(t); }
  inner('x');
});
