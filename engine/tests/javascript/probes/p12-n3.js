app.get('/a', (req, res) => {
  const inner = (t) => res.send(t);
  inner(req.query.a);
});
app.get('/b', (req, res) => {
  const inner = (t) => res.send(t);
  inner('x');
});
