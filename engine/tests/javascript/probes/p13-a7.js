class A {
  run = (t) => { res.send(t); };
}
class B {
  run(t) { res.end(t); }
}
app.get("/a", (req, res) => {
  x.run(req.query.a);
});
