const vm = require('vm');
app.get("/", (req, res) => {
  new vm.Script(req.query.a);
  vm.runInThisContext(req.query.a);
});
