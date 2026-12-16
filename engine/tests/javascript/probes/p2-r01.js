app.get("/", (req, res) => {
  new RegExp(req.query.q);
  RegExp(req.query.q, 'g');
  new RegExp(escapeRegExp(req.query.q));
  new RegExp(req.query.q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  new RegExp(req.query.q.replace(/[.*+?^${}()|[\]\\]/gi, 'x'));
  new RegExp(_.escapeRegExp(req.query.q));
  new RegExp('^' + req.query.q);
});
