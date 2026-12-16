app.get("/", async (req, res) => {
  const users = req.body.users; users.filter((u) => u.id);
});
