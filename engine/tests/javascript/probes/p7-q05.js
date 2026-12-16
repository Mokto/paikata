app.get("/", async (req, res) => {
  list.find((item) => item.id === req.params.id);
});
