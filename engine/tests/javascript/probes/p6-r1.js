app.get("/", (req, res) => {
  let t = 'x';
  if (a) {
    t = req.query.a;
    return;
  }
  res.send(t);
});
