app.get("/", (req, res) => {
  m.set(...req.query.a); res.send(m);
});
