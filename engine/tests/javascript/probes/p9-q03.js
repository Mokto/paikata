app.get("/", async (req, res) => {
  const l = await M.findAll({ where: { id: req.body.id } }); l.forEach(x => { res.end(x.a); });
});
