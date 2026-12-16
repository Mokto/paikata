import { Script } from 'node:vm';
app.get("/", (req, res) => {
  new Script(req.query.a);
  new vm.Script(req.query.a);
  x.runInContext(req.query.a);
});
