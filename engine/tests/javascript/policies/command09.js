import { exec, execSync, execFile, execFileSync, spawn, spawnSync } from 'child_process';
import * as cp from 'node:child_process';
import cpd from 'child_process';
const req2 = require('child_process');
const { exec: run } = require('node:child_process');
const shell = require('shelljs');
const execa = require('execa');
app.post('/s', async (req, res) => {
  cp.execFile('ls', [req.query.a], { cwd: '/', shell: true })
  cp.execFile('ls', [req.body], { cwd: '/', shell: true })
  cp.execFile('ls', [req.params.id], { cwd: '/', shell: true })
  cp.execFile('ls', [req.headers['x']], { cwd: '/', shell: true })
  cp.execFile('ls', [req.cookies.c], { cwd: '/', shell: true })
  cp.execFile('ls', [req.signedCookies.s], { cwd: '/', shell: true })
  cp.execFile('ls', [req.url], { cwd: '/', shell: true })
  cp.execFile('ls', [req.originalUrl], { cwd: '/', shell: true })
  cp.execFile('ls', [req.path], { cwd: '/', shell: true })
  cp.execFile('ls', [req.payload.p], { cwd: '/', shell: true })
  cp.execFile('ls', [req.nextUrl], { cwd: '/', shell: true })
  cp.execFile('ls', [req.get('x')], { cwd: '/', shell: true })
  cp.execFile('ls', [req.header('x')], { cwd: '/', shell: true })
  cp.execFile('ls', [req.param('x')], { cwd: '/', shell: true })
  cp.execFile('ls', [await req.json()], { cwd: '/', shell: true })
  cp.execFile('ls', [await req.text()], { cwd: '/', shell: true })
  cp.execFile('ls', [await req.formData()], { cwd: '/', shell: true })
  cp.execFile('ls', [request.query.a], { cwd: '/', shell: true })
  cp.execFile('ls', [ctx.query.a], { cwd: '/', shell: true })
  cp.execFile('ls', [ctx.request.body.x], { cwd: '/', shell: true })
  cp.execFile('ls', [context.request.query], { cwd: '/', shell: true })
  cp.execFile('ls', [event.body], { cwd: '/', shell: true })
  cp.execFile('ls', [evt.queryStringParameters.q], { cwd: '/', shell: true })
  cp.execFile('ls', [event.multiValueQueryStringParameters], { cwd: '/', shell: true })
  cp.execFile('ls', [event.pathParameters.id], { cwd: '/', shell: true })
  cp.execFile('ls', [reqs.query.a], { cwd: '/', shell: true })
  cp.execFile('ls', [req?.query.a], { cwd: '/', shell: true })
  cp.execFile('ls', [x.req.query], { cwd: '/', shell: true })
  cp.execFile('ls', [req.query?.a], { cwd: '/', shell: true })
  cp.execFile('ls', [res.query.a], { cwd: '/', shell: true })
  cp.execFile('ls', ['literal'], { cwd: '/', shell: true })
  cp.execFile('ls', [request.foo], { cwd: '/', shell: true })
  cp.execFile('ls', [event.headers], { cwd: '/', shell: true })
});
app.post('/z', async (req, res) => {
  cp.execFile('ls', [parseInt(req.query.a)], { cwd: '/', shell: true })
  cp.execFile('ls', [parseFloat(req.query.a)], { cwd: '/', shell: true })
  cp.execFile('ls', [Number(req.query.a)], { cwd: '/', shell: true })
  cp.execFile('ls', [Number.parseInt(req.query.a)], { cwd: '/', shell: true })
  cp.execFile('ls', [Number.parseFloat(req.query.a)], { cwd: '/', shell: true })
});
