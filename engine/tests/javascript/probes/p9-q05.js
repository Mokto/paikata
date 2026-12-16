app.get("/", async (req, res) => {
  const l = await M.findAll(req.body); l.forEach(x => { const y = { a: x.a }; res.end(y); });
});
