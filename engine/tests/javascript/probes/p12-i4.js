app.get("/", (req, res) => {
  const t = ((x) => 'c')(req.query.a); res.send(t);
});
