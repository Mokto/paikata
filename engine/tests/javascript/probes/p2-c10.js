function a() { const cp = require('child_process'); }
app.get("/", (req, res) => {
  cp.exec(req.query.c);
});
