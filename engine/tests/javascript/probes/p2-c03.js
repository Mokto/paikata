import { exec as run } from 'child_process';
app.get("/", (req, res) => {
  exec(req.query.c);
});
