app.get("/", async (req, res) => {
  users.find((u) => u.id === req.params.id);
});
