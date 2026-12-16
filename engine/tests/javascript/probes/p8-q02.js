app.get("/", async (req, res) => {
  res.find(() => req.query.a);
});
