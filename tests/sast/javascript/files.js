const fs = require('fs');
const fsp = require('node:fs/promises');
const path = require('path');
const express = require('express');
const app = express();

app.get('/download', async (req, res) => {
  // ruleid: node-path-traversal
  res.download(path.join(__dirname, 'files', req.query.name));
  // ruleid: node-path-traversal
  const data = fs.readFileSync('/srv/data/' + req.params.file);
  // ruleid: node-path-traversal
  await fsp.writeFile(path.resolve('uploads', req.body.filename), req.body.content);
  // ruleid: node-path-traversal
  res.sendFile(req.query.file);
  // ok: node-path-traversal
  res.sendFile(req.query.file, { root: path.join(__dirname, 'public') });
  // ok: node-path-traversal
  fs.readFile(path.join('/srv/data', path.basename(req.params.file)), () => {});
  // ok: node-path-traversal
  fs.readFile('/srv/data/index.json', () => {});
  res.end(data);
});

function cli(file) {
  // ok: node-path-traversal
  return fs.readFileSync(file);
}
