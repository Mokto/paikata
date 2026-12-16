app.get("/a", (req, res) => {
  let f = (t) => res.send(t);
  f = (t) => res.end('x');
  f(req.query.a);
});
