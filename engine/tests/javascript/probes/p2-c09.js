app.get("/", (req, res) => {
  exec(req.query.c);
});
import { exec } from 'child_process';
