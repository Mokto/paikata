app.get("/", (req, res) => {
  db.query(req.query.a);
  this.db.query('x' + req.query.a);
  getDb().query(req.query.a);
  foo.query(req.query.a);
  knex.raw(req.query.a);
  x.raw(req.query.a);
  UserDb.query(req.query.a);
  conn.execute(req.query.a);
  models.sequelize.query(req.query.a);
  prisma.$queryRawUnsafe(req.query.a);
  Sequelize.literal(req.query.a);
  sequelize.literal(req.query.a, 1);
  this.client
    .query(req.query.a);
  db.query(`select ${req.query.a}`);
});
