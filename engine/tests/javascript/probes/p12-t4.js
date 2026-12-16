app.get("/", (req, res) => {
  const x = req.query.a; User.find({ k: typeof x === 'string' ? x : '' });
});
