app.get("/", (req, res) => {
  User.find(typeof req.query.a);
});
