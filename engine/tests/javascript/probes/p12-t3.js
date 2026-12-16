app.get("/", (req, res) => {
  const x = req.query.a; User.find(typeof x);
});
