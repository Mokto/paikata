app.get("/", async (req, res) => {
  const users = req.body.users; users.find((u) => u.id === 1);
});
