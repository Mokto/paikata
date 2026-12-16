app.get("/", (req, res) => {
  let t = 'x';
  if (a) {
    t = req.query.a;
    if (b) { return; } else { return; }
  }
  res.send(t);
});
