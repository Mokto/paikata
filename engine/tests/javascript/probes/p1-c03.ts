app.get("/", async (req, res) => {
  req.query.list.forEach(x => res.end(x));
});
