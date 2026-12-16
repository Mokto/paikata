app.get("/", async (req, res) => {
  res.end(() => req.query.a);
});
