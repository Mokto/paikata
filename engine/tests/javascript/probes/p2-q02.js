app.get("/", (req, res) => {
  escape(res.send(req.query.a));
});
