app.get("/", (req, res) => {
  m.put('k', req.query.a); res.send(m.get('k'));
});
