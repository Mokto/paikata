const { exec, execFile, spawn } = require('child_process');
const cp = require('node:child_process');
const express = require('express');
const app = express();

app.get('/ping', (req, res) => {
  const host = req.query.host;
  // ruleid: node-command-injection
  exec(`ping -c 1 ${host}`, (err, out) => res.send(out));
  // ruleid: node-command-injection
  cp.execSync('nslookup ' + req.query.name);
  // ruleid: node-command-injection
  spawn('sh', ['-c', req.body.script], { shell: true });
  // ok: node-command-injection
  execFile('ping', ['-c', '1', host], (err, out) => res.send(out));
  // ok: node-command-injection
  spawn('ping', ['-c', '1', host]);
  // ok: node-command-injection
  exec('uptime');
  // ok: node-command-injection
  exec(`ping -c ${parseInt(req.query.count, 10)} example.invalid`);
});

function local(name) {
  // ok: node-command-injection
  exec(`git log ${name}`);
}

router.post('/lambda', async (ctx) => {
  // ruleid: node-command-injection
  cp.exec(ctx.request.body.command);
});

exports.handler = async (event) => {
  // ruleid: node-command-injection
  exec('convert ' + event.queryStringParameters.file);
};
