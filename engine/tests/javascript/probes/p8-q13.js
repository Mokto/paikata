app.get("/", async (req, res) => {
  const users = req.body.users; users.foo((u) => u);
});
