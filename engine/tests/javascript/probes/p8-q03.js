app.get("/", async (req, res) => {
  list.foo(() => req.query.a);
});
