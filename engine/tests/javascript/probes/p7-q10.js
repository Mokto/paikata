app.get("/", async (req, res) => {
  const l = req.body.l; foo(l, (u) => 1);
});
