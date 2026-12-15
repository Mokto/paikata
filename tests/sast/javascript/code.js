const vm = require('vm');
const express = require('express');
const app = express();

app.post('/calc', (req, res) => {
  // ruleid: node-code-injection
  const result = eval(req.body.expression);
  // ruleid: node-code-injection, js-dynamic-function
  const fn = new Function('x', req.body.code);
  // ruleid: node-code-injection
  vm.runInNewContext(req.query.script, {});
  // ruleid: node-code-injection
  setTimeout('handle(' + req.query.id + ')', 10);
  // ok: node-code-injection
  setTimeout(() => handle(req.query.id), 10);
  // ok: node-code-injection
  const data = JSON.parse(req.body.payload);
  // ok: node-code-injection
  eval('1 + 1');
  // ok: js-dynamic-function
  const formatter = new Formatter(req.body.code);
  res.send({ result, fn, data, formatter });
});
