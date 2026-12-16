app.get("/", async (req, res) => {
  list.find(function () { return req.query.a; });
});
