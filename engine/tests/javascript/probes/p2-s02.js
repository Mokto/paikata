app.get("/", (req, res) => {
  qb.where('a = ' + req.query.a);
  qb.where(req.query.a);
  qb.where(foo('a' + req.query.a));
  qb.where(`a = ${req.query.a}`);
  qb.where({ a: req.query.a });
  const x = req.query.a;
  qb.orderBy('a' + x);
  qb.where(x + 'a', 1);
  qb.where(`plain`, req.query.a);
  qb.groupBy(`${x}`);
});
