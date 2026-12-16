import { runInContext } from 'vm';
app.get("/", (req, res) => {
  new Script(req.query.a);
  runInContext(req.query.a);
  y.compileFunction(req.query.a);
});
