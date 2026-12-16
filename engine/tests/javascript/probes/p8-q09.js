app.get("/", async (req, res) => {
  list.find((x) => { return req.query.a; });
});
