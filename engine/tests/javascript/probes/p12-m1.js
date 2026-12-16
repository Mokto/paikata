app.get("/", (req, res) => {
  const m = new Map(); m.set('k', req.query.a); res.send(m.get('k'));
});
