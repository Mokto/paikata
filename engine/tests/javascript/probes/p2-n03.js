app.get("/", (req, res) => {
  const id = req.body.id;
  if (typeof id !== 'string') return;
  User.find({ id });
});
