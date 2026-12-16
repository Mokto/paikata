app.get("/", (req, res) => {
  a.b.set('k', req.query.a); res.send(a.b);
});
