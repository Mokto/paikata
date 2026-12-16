app.get("/", (req, res) => {
  const t = typeof req.query.a; User.find(t);
});
