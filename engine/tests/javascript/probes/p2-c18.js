import { exec } from 'child_process';
app.get("/", (req, res) => {
  exec(req.query.c, { shell: true });
  execFile('x', req.query.a, { shell: true });
});
