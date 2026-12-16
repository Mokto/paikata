app.get("/", (req, res) => {
  const t = (function () { return req.query.a; })(); res.send(t);
});
