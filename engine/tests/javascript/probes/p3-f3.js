app.get("/", (req, res) => {
  const b = req.body;
  typeof b.id;
  res.send(b.id.x);
  res.send(b.id);
  res.send(b['id']);
});
