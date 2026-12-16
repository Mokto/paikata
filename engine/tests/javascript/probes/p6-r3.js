app.get("/", (req, res) => {
  let t = 'x';
  if (a) {
    t = req.query.a;
    throw new Error();
  }
  res.send(t);
});
