class A {
  run(t) { res.send(t); }
}
app.get("/a", (req, res) => {
  x.run(req.query.a);
});
