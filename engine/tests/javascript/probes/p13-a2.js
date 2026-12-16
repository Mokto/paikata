class A {
  run(t) { res.send(t); }
  go(req) { this.run(req.query.a); }
}
class B {
  run(t) { res.end(t); }
}
