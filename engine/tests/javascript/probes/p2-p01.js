import fs from 'fs';
import { readFile } from 'fs/promises';
const fse = require('fs-extra');
app.get("/", (req, res) => {
  fs.readFileSync(req.query.f);
  readFile(req.query.f);
  fse.outputFile(req.query.f, 'x');
  fs.readFileSync(path.basename(req.query.f));
  fs.readFileSync(basename(req.query.f));
  fs.foo(req.query.f);
});
