app.get("/", async (req, res) => {
  const l = req.query.list; l.forEach(x => { res.end(x); });
});
