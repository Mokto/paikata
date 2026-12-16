const logs = [];
app.get('/a', (req, res) => { logs.push(req.query.a); });
app.get('/b', (req, res) => { res.send(logs.join(',')); });
