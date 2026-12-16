const o = {
  run(t) { res.send(t); },
};
const p = {
  run(t) { res.end(t); },
};
app.get("/a", (req, res) => {
  o.run(req.query.a);
});
