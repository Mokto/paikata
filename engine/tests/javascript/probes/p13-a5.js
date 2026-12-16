class A {
  run(t) { return t; }
}
class B {
  run(t) { return 'c'; }
}
app.get("/a", (req, res) => {
  res.send(x.run(req.query.a));
});
