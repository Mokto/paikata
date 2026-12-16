app.get("/", (req, res) => {
  const b = req.body;
  b.id = 'x';
  res.send(b.id);
  res.send(b.name);
  res.send(b);
});
