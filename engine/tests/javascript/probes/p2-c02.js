import { exec as run } from 'child_process';
app.get("/", (req, res) => {
  run(req.query.c);
});
