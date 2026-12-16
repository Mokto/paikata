app.get("/", (req, res) => {
  res.sendFile(req.query.f);
  res.sendFile(req.query.f, { root: '/x' });
  res.sendFile(req.query.f, cb);
  res.sendFile(req.query.f, {}, cb);
  res.download(req.query.f);
  reply.sendFile(req.query.f);
  resp.sendFile(req.query.f);
  res.sendFile(req.query.f, { root: '/x', dotfiles: 1 }, cb);
});
