function outer() {
  function inner(t) { res.send(t); }
}
app.get('/a', (req, res) => {
  inner(req.query.a);
});
