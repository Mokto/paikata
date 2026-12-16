import vm from 'vm';
app.get("/", (req, res) => {
  vm.runInNewContext(req.query.a);
  new vm.Script(req.query.a);
  new Script(req.query.a);
  runInContext(req.query.a);
});
