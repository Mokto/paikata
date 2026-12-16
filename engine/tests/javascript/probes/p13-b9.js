const inner = (t) => res.send(t);
app.get("/a", (req, res) => {
  inner(req.query.a);
});
const inner2 = 1;
