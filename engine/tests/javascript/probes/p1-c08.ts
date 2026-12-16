app.get("/", async (req, res) => {
  const l = req.query.list; l.then(x => res.end(x));
});
