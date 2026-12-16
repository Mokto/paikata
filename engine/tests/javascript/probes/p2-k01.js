app.get("/", (req, res) => {
  eval(req.query.a);
  eval(req.query.a, 1);
  new Function('a', req.query.b);
  new Function(req.query.b, 'x');
  setTimeout(req.query.a, 1);
  setInterval(req.query.a);
  Function(req.query.a)();
  window.eval(req.query.a);
});
