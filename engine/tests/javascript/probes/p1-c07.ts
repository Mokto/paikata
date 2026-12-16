app.get("/", async (req, res) => {
  const l = req.query.list; foo(l, x => res.end(x));
});
