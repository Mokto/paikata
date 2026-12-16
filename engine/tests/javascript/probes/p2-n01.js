app.get("/", (req, res) => {
  User.find(req.query);
  User.find({ where: req.query });
  User.find({ name: req.query.n });
  db.collection('u').find(req.query);
  users.findOne(req.body);
  foo.find(req.body);
  User.find(String(req.query.n));
  User.find(req.query.n.toString());
  User.find(schema.parse(req.body));
  this.db.users.find(req.query);
  db.things.find(req.query);
  userModel.findOne(req.body);
  x.db.y.find(req.query);
  User.find(new ObjectId(req.query.id));
  User.find(mongoose.Types.ObjectId(req.query.id));
  User.find({ ...req.body, where: 1 });
});
