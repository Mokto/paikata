import { exec, execSync, execFile, execFileSync, spawn, spawnSync } from 'child_process';
import * as cp from 'node:child_process';
import cpd from 'child_process';
const req2 = require('child_process');
const { exec: run } = require('node:child_process');
const shell = require('shelljs');
const execa = require('execa');
app.post('/s', async (req, res) => {
  execFile('ls', [req.query.a], { shell: true })
  execFile('ls', [req.body], { shell: true })
  execFile('ls', [req.params.id], { shell: true })
  execFile('ls', [req.headers['x']], { shell: true })
  execFile('ls', [req.cookies.c], { shell: true })
  execFile('ls', [req.signedCookies.s], { shell: true })
  execFile('ls', [req.url], { shell: true })
  execFile('ls', [req.originalUrl], { shell: true })
  execFile('ls', [req.path], { shell: true })
  execFile('ls', [req.payload.p], { shell: true })
  execFile('ls', [req.nextUrl], { shell: true })
  execFile('ls', [req.get('x')], { shell: true })
  execFile('ls', [req.header('x')], { shell: true })
  execFile('ls', [req.param('x')], { shell: true })
  execFile('ls', [await req.json()], { shell: true })
  execFile('ls', [await req.text()], { shell: true })
  execFile('ls', [await req.formData()], { shell: true })
  execFile('ls', [request.query.a], { shell: true })
  execFile('ls', [ctx.query.a], { shell: true })
  execFile('ls', [ctx.request.body.x], { shell: true })
  execFile('ls', [context.request.query], { shell: true })
  execFile('ls', [event.body], { shell: true })
  execFile('ls', [evt.queryStringParameters.q], { shell: true })
  execFile('ls', [event.multiValueQueryStringParameters], { shell: true })
  execFile('ls', [event.pathParameters.id], { shell: true })
  execFile('ls', [reqs.query.a], { shell: true })
  execFile('ls', [req?.query.a], { shell: true })
  execFile('ls', [x.req.query], { shell: true })
  execFile('ls', [req.query?.a], { shell: true })
  execFile('ls', [res.query.a], { shell: true })
  execFile('ls', ['literal'], { shell: true })
  execFile('ls', [request.foo], { shell: true })
  execFile('ls', [event.headers], { shell: true })
});
app.post('/z', async (req, res) => {
  execFile('ls', [parseInt(req.query.a)], { shell: true })
  execFile('ls', [parseFloat(req.query.a)], { shell: true })
  execFile('ls', [Number(req.query.a)], { shell: true })
  execFile('ls', [Number.parseInt(req.query.a)], { shell: true })
  execFile('ls', [Number.parseFloat(req.query.a)], { shell: true })
});
