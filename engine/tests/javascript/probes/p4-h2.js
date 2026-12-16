const logs = [];
const handlers = {
  a: (req, res) => { logs.push(req.query.a); },
  b: (req, res) => { res.send(logs.join(',')); },
};
