app.get("/", async (req, res) => {
  const l = req.query.list; l.forEach(function (x) { res.end(x); });
});
