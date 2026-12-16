app.get("/", (req, res) => {
  const b = req.body;
  if (typeof b.id !== 'string') return;
  User.find({ id: b.id });
  User.find(b);
});
