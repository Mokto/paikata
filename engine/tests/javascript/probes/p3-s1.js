app.get("/", (req, res) => {
  const t = req.query.a;
  escape(res.send(t));
});
