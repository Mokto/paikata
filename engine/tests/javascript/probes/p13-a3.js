class A {
  run(t) { res.send(t); }
}
class B {
  run(t) { res.end(t); }
}
app.get("/a", (req, res) => {
  new A().run(req.query.a);
});
