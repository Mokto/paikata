class C {
  constructor(req) { this.v = req.query.a; }
  out(res) { res.send(this.v); }
}
function g(req, res) {
  const self = { v: req.query.a };
  res.send(self.v);
}
