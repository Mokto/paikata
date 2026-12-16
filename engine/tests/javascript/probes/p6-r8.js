app.get("/", (req, res) => {
  let t = 'x';
  switch (k) {
    case 1:
      t = req.query.a;
      return;
  }
  res.send(t);
});
