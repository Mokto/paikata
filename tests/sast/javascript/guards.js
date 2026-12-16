const fs = require('fs');
const path = require('path');
const { exec } = require('child_process');
const express = require('express');
const app = express();

// The native JavaScript taint engine does not evaluate validation guards yet.

const REPORTS = '/srv/reports';
const TOOLS = new Set(['convert', 'identify']);
const PAGES = ['/home', '/account'];

app.get('/tools', (req, res) => {
  const tool = req.query.tool;
  if (!TOOLS.has(tool)) {
    return res.status(400).end();
  }
  // todook: node-command-injection
  exec('run ' + tool);
  res.end();
});

app.get('/tools/legacy', (req, res) => {
  const tool = req.query.tool;
  if (!TOOLS.has(tool)) {
    console.warn('unknown tool');
  }
  // ruleid: node-command-injection
  exec('run ' + tool);
  res.end();
});

app.get('/next', (req, res) => {
  const next = req.query.next;
  if (PAGES.includes(next)) {
    // todook: node-open-redirect
    return res.redirect(next);
  }
  // ruleid: node-open-redirect
  res.redirect(next);
});

app.get('/reports', (req, res) => {
  const file = path.resolve(REPORTS, req.query.name);
  if (!file.startsWith(REPORTS + path.sep)) {
    return res.sendStatus(404);
  }
  // todook: node-path-traversal
  fs.createReadStream(file).pipe(res);
});

app.get('/drafts', (req, res) => {
  const file = REPORTS + '/' + req.query.name;
  if (!file.startsWith(REPORTS)) {
    return res.sendStatus(404);
  }
  // ruleid: node-path-traversal
  fs.createReadStream(file).pipe(res);
});

app.get('/search', (req, res) => {
  const term = req.query.term;
  if ('abcdefghijklmnopqrstuvwxyz'.includes(term)) {
    // ruleid: node-command-injection
    exec('grep ' + term + ' /srv/index');
  }
  res.end();
});
