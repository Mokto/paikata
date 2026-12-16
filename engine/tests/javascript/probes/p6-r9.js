app.get("/", (req, res) => {
  let t = 'x';
  try {
    t = req.query.a;
    return;
  } catch (e) {}
  res.send(t);
});
