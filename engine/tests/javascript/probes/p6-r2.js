app.get("/", (req, res) => {
  let t = 'x';
  if (a) {
    t = req.query.a;
  } else {
    return;
  }
  res.send(t);
});
