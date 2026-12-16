app.get("/", (req, res) => {
  foo(m, req.query.a); res.send(m.get('k'));
});
