app.get("/", (req, res) => {
  let t = 'x';
  if (a) {
    t = req.query.a;
    if (b) return;
  }
  res.send(t);
});
