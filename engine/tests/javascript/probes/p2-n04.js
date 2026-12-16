app.get("/", (req, res) => {
  const id = req.body.id;
  User.find({ id });
  typeof id;
  User.find({ id });
});
