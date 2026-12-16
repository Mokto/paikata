app.get("/", async (req, res) => {
  const l = req.query.list; l.map(x => res.end(x));
});
