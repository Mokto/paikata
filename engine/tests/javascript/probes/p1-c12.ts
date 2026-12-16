app.get("/", async (req, res) => {
  const l = req.query.list; l.a.forEach(x => res.end(x));
});
