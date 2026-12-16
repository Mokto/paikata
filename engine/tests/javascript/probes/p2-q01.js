function f(x) { res.send(x); }
app.get("/", (req, res) => {
  escape(f(req.query.a));
});
