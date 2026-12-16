app.get("/", (req, res) => {
  const b = {};
  b.id = req.query.a;
  res.send(b);
  res.send(b.name);
  res.send(b.id.x);
  res.send(b['id']);
});
