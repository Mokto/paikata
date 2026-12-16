app.get('/a', (req, res) => {
  let t = 'x';
  if (a) {
    t = req.query.a;
    return;
  }
  res.send(t);
  let u = 'x';
  if (a) u = req.query.a; else return;
  res.send(u);
  const users = req.body.users;
  users.find((v) => v.id === 1);
  const w = req.query.w;
  accounts.find((v) => v.id === w);
  accounts.find((v) => v.id === req.query.w);
  let s = 'x';
  switch (k) {
    case 1:
      s = req.query.a;
      return;
  }
  res.send(s);
});
