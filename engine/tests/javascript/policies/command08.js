import { exec, execSync, execFile, execFileSync, spawn, spawnSync } from 'child_process';
import * as cp from 'node:child_process';
import cpd from 'child_process';
const req2 = require('child_process');
const { exec: run } = require('node:child_process');
const shell = require('shelljs');
const execa = require('execa');
app.post('/s', async (req, res) => {
  spawnSync('ls', [req.query.a], { shell: false })
  spawnSync('ls', [req.body], { shell: false })
  spawnSync('ls', [req.params.id], { shell: false })
  spawnSync('ls', [req.headers['x']], { shell: false })
  spawnSync('ls', [req.cookies.c], { shell: false })
  spawnSync('ls', [req.signedCookies.s], { shell: false })
  spawnSync('ls', [req.url], { shell: false })
  spawnSync('ls', [req.originalUrl], { shell: false })
  spawnSync('ls', [req.path], { shell: false })
  spawnSync('ls', [req.payload.p], { shell: false })
  spawnSync('ls', [req.nextUrl], { shell: false })
  spawnSync('ls', [req.get('x')], { shell: false })
  spawnSync('ls', [req.header('x')], { shell: false })
  spawnSync('ls', [req.param('x')], { shell: false })
  spawnSync('ls', [await req.json()], { shell: false })
  spawnSync('ls', [await req.text()], { shell: false })
  spawnSync('ls', [await req.formData()], { shell: false })
  spawnSync('ls', [request.query.a], { shell: false })
  spawnSync('ls', [ctx.query.a], { shell: false })
  spawnSync('ls', [ctx.request.body.x], { shell: false })
  spawnSync('ls', [context.request.query], { shell: false })
  spawnSync('ls', [event.body], { shell: false })
  spawnSync('ls', [evt.queryStringParameters.q], { shell: false })
  spawnSync('ls', [event.multiValueQueryStringParameters], { shell: false })
  spawnSync('ls', [event.pathParameters.id], { shell: false })
  spawnSync('ls', [reqs.query.a], { shell: false })
  spawnSync('ls', [req?.query.a], { shell: false })
  spawnSync('ls', [x.req.query], { shell: false })
  spawnSync('ls', [req.query?.a], { shell: false })
  spawnSync('ls', [res.query.a], { shell: false })
  spawnSync('ls', ['literal'], { shell: false })
  spawnSync('ls', [request.foo], { shell: false })
  spawnSync('ls', [event.headers], { shell: false })
});
app.post('/z', async (req, res) => {
  spawnSync('ls', [parseInt(req.query.a)], { shell: false })
  spawnSync('ls', [parseFloat(req.query.a)], { shell: false })
  spawnSync('ls', [Number(req.query.a)], { shell: false })
  spawnSync('ls', [Number.parseInt(req.query.a)], { shell: false })
  spawnSync('ls', [Number.parseFloat(req.query.a)], { shell: false })
});
