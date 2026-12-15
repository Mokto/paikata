const express = require('express');
const axios = require('axios');
const escapeHtml = require('escape-html');
const app = express();

app.get('/proxy', async (req, res) => {
  // ruleid: node-ssrf
  const page = await axios.get(req.query.url);
  // ruleid: node-ssrf
  await fetch(req.body.webhook, { method: 'POST' });
  // ok: node-ssrf
  await fetch(`https://api.example.invalid/items/${req.query.id}`);
  // ok: node-ssrf
  await axios.get('https://api.example.invalid/search?q=' + encodeURIComponent(req.query.q));
  res.json(page.data);
});

app.get('/login', (req, res) => {
  // ruleid: node-open-redirect
  res.redirect(req.query.next);
  // ruleid: node-open-redirect
  res.redirect(302, req.query.returnTo);
  // ok: node-open-redirect
  res.redirect('/profile/' + req.query.id);
  // ok: node-open-redirect
  res.redirect('/home');
});

app.get('/hello', (req, res) => {
  // ruleid: node-reflected-xss
  res.send('<h1>Hello ' + req.query.name + '</h1>');
  // ruleid: node-reflected-xss
  res.write(`<p>${req.params.msg}</p>`);
  // ok: node-reflected-xss
  res.send('<h1>Hello ' + escapeHtml(req.query.name) + '</h1>');
  // ok: node-reflected-xss
  res.send({ name: req.query.name });
  // ok: node-reflected-xss
  res.json({ greeting: req.query.name });
});

app.get('/search', (req, res) => {
  // ruleid: node-regex-injection
  const re = new RegExp(req.query.pattern);
  // ok: node-regex-injection
  const fixed = new RegExp('^' + escapeStringRegexp(req.query.prefix));
  // ok: node-regex-injection
  const literal = new RegExp('^[a-z]+$');
  res.json({ ok: re.test('a') && fixed.test('b') && literal.test('c') });
});
