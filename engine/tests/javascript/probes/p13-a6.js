class A {
  run(t) { return 'c'; }
}
app.get("/a", (req, res) => {
  res.send(x.run(req.query.a));
});
