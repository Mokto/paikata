app.get("/", async (req, res) => {
  const l = req.query.list; l.foo(x => res.end(x));
});
