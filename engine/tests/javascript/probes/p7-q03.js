app.get("/", async (req, res) => {
  res.end((x) => x === req.query.a);
});
