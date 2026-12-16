app.get("/", (req, res) => {
  if (typeof req.body.id !== 'string') return;
  User.find({ id: req.body.id });
});
