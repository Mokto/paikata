app.get("/", (req, res) => {
  const t = (() => req.query.a)(); res.send(t);
});
