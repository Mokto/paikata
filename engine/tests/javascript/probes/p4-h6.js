let o = '';
const setIt = (req) => { o = req.query.a; };
app.get('/b', (req, res) => { res.send(o); });
