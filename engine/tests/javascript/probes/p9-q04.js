app.get("/", async (req, res) => {
  const l = await M.findAll(req.body); l.forEach(x => { res.end(x.a); });
});
