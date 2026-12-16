import cp from 'child_process';
app.get("/", (req, res) => {
  cp.execFile('x', req.query.a, { shell: true, cwd: 1 });
  cp.spawn('x', [req.query.a], { shell: false });
});
