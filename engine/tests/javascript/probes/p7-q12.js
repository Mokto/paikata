app.get("/", async (req, res) => {
  const t = req.query.a; users.find((u) => u.id === t);
});
