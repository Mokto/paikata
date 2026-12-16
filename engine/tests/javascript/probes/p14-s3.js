app.get("/", (req, res) => {
  this.m.set('k', req.query.a); res.send(this.m);
});
