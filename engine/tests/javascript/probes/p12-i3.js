app.get("/", (req, res) => {
  const t = ((x) => x)(req.query.a); res.send(t);
});
