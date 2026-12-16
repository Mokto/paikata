app.get("/", async (req, res) => {
  const o = { l: req.query.list }; o.l.forEach(x => res.end(x));
});
