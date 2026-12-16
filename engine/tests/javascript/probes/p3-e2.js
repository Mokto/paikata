app.get("/", (req, res) => {
  let s = '';
  s += req.query.a;
  res.send(s);
  const arr = [];
  arr[0] = req.query.b;
  res.send(arr);
});
