app.get("/", (req, res) => {
  const m = {}; m.set('k', req.query.a); res.send(m.get('k'));
});
