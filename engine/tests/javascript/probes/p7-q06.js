app.get("/", async (req, res) => {
  foo((item) => item.id === req.params.id);
});
