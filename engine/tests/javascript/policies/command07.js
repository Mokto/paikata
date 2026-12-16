import { exec, execSync, execFile, execFileSync, spawn, spawnSync } from 'child_process';
import * as cp from 'node:child_process';
import cpd from 'child_process';
const req2 = require('child_process');
const { exec: run } = require('node:child_process');
const shell = require('shelljs');
const execa = require('execa');
app.post('/s', async (req, res) => {
  spawn('sh', req.query.a, { shell: true })
  spawn('sh', req.body, { shell: true })
  spawn('sh', req.params.id, { shell: true })
  spawn('sh', req.headers['x'], { shell: true })
  spawn('sh', req.cookies.c, { shell: true })
  spawn('sh', req.signedCookies.s, { shell: true })
  spawn('sh', req.url, { shell: true })
  spawn('sh', req.originalUrl, { shell: true })
  spawn('sh', req.path, { shell: true })
  spawn('sh', req.payload.p, { shell: true })
  spawn('sh', req.nextUrl, { shell: true })
  spawn('sh', req.get('x'), { shell: true })
  spawn('sh', req.header('x'), { shell: true })
  spawn('sh', req.param('x'), { shell: true })
  spawn('sh', await req.json(), { shell: true })
  spawn('sh', await req.text(), { shell: true })
  spawn('sh', await req.formData(), { shell: true })
  spawn('sh', request.query.a, { shell: true })
  spawn('sh', ctx.query.a, { shell: true })
  spawn('sh', ctx.request.body.x, { shell: true })
  spawn('sh', context.request.query, { shell: true })
  spawn('sh', event.body, { shell: true })
  spawn('sh', evt.queryStringParameters.q, { shell: true })
  spawn('sh', event.multiValueQueryStringParameters, { shell: true })
  spawn('sh', event.pathParameters.id, { shell: true })
  spawn('sh', reqs.query.a, { shell: true })
  spawn('sh', req?.query.a, { shell: true })
  spawn('sh', x.req.query, { shell: true })
  spawn('sh', req.query?.a, { shell: true })
  spawn('sh', res.query.a, { shell: true })
  spawn('sh', 'literal', { shell: true })
  spawn('sh', request.foo, { shell: true })
  spawn('sh', event.headers, { shell: true })
});
app.post('/z', async (req, res) => {
  spawn('sh', parseInt(req.query.a), { shell: true })
  spawn('sh', parseFloat(req.query.a), { shell: true })
  spawn('sh', Number(req.query.a), { shell: true })
  spawn('sh', Number.parseInt(req.query.a), { shell: true })
  spawn('sh', Number.parseFloat(req.query.a), { shell: true })
});
