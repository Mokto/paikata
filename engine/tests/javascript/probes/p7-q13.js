app.get("/", async (req, res) => {
  const t = req.query.a; users.find(function (u) { return u.id === t; });
});
