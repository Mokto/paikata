import { exec, execSync, execFile, execFileSync, spawn, spawnSync } from 'child_process';
import * as cp from 'node:child_process';
import cpd from 'child_process';
const req2 = require('child_process');
const { exec: run } = require('node:child_process');
const shell = require('shelljs');
const execa = require('execa');
app.post('/s', async (req, res) => {
  exec(`ls ${req.query.a}`)
  exec(`ls ${req.body}`)
  exec(`ls ${req.params.id}`)
  exec(`ls ${req.headers['x']}`)
  exec(`ls ${req.cookies.c}`)
  exec(`ls ${req.signedCookies.s}`)
  exec(`ls ${req.url}`)
  exec(`ls ${req.originalUrl}`)
  exec(`ls ${req.path}`)
  exec(`ls ${req.payload.p}`)
  exec(`ls ${req.nextUrl}`)
  exec(`ls ${req.get('x')}`)
  exec(`ls ${req.header('x')}`)
  exec(`ls ${req.param('x')}`)
  exec(`ls ${await req.json()}`)
  exec(`ls ${await req.text()}`)
  exec(`ls ${await req.formData()}`)
  exec(`ls ${request.query.a}`)
  exec(`ls ${ctx.query.a}`)
  exec(`ls ${ctx.request.body.x}`)
  exec(`ls ${context.request.query}`)
  exec(`ls ${event.body}`)
  exec(`ls ${evt.queryStringParameters.q}`)
  exec(`ls ${event.multiValueQueryStringParameters}`)
  exec(`ls ${event.pathParameters.id}`)
  exec(`ls ${reqs.query.a}`)
  exec(`ls ${req?.query.a}`)
  exec(`ls ${x.req.query}`)
  exec(`ls ${req.query?.a}`)
  exec(`ls ${res.query.a}`)
  exec(`ls ${'literal'}`)
  exec(`ls ${request.foo}`)
  exec(`ls ${event.headers}`)
});
app.post('/z', async (req, res) => {
  exec(`ls ${parseInt(req.query.a)}`)
  exec(`ls ${parseFloat(req.query.a)}`)
  exec(`ls ${Number(req.query.a)}`)
  exec(`ls ${Number.parseInt(req.query.a)}`)
  exec(`ls ${Number.parseFloat(req.query.a)}`)
});
