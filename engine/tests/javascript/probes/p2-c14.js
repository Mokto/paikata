import * as cp from 'child_process';
app.get("/", (req, res) => {
  cp.spawn(req.query.c);
});
