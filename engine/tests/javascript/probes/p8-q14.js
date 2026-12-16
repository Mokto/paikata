app.get("/", async (req, res) => {
  list.find(() => req.query.a, 1);
});
