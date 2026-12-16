app.get("/", async (req, res) => {
  const l = req.query.list; for (const x of l) { res.end(x); }
});
