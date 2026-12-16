app.get("/", async (req, res) => {
  list.find(1, () => req.query.a);
});
