app.get("/", async (req, res) => {
  res.end((x) => req.query.a);
});
