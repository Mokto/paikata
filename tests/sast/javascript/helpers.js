const { exec } = require('child_process');
const express = require('express');
const router = express.Router();

function runPing(host) {
  // ruleid: node-command-injection
  exec('ping -c 1 ' + host);
}

function lookup(pool, name) {
  // ruleid: node-sql-injection
  return pool.query("SELECT * FROM users WHERE name = '" + name + "'");
}

function audit(pool, name) {
  // ok: node-sql-injection
  return pool.query('INSERT INTO audit (name) VALUES ($1)', [name]);
}

function uptime(label) {
  // ok: node-command-injection
  exec('uptime', () => label);
}

router.get('/ping', (req, res) => {
  runPing(req.query.host);
  lookup(req.app.locals.pool, req.query.name);
  audit(req.app.locals.pool, req.query.name);
  uptime(req.query.label);
  res.end();
});

module.exports = router;
