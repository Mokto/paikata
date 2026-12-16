import { exec, execSync, execFile, execFileSync, spawn, spawnSync } from 'child_process';
import * as cp from 'node:child_process';
import cpd from 'child_process';
const req2 = require('child_process');
const { exec: run } = require('node:child_process');
const shell = require('shelljs');
const execa = require('execa');
app.post('/s', async (req, res) => {
  exec(req.query.a)
  exec(req.body)
  exec(req.params.id)
  exec(req.headers['x'])
  exec(req.cookies.c)
  exec(req.signedCookies.s)
  exec(req.url)
  exec(req.originalUrl)
  exec(req.path)
  exec(req.payload.p)
  exec(req.nextUrl)
  exec(req.get('x'))
  exec(req.header('x'))
  exec(req.param('x'))
  exec(await req.json())
  exec(await req.text())
  exec(await req.formData())
  exec(request.query.a)
  exec(ctx.query.a)
  exec(ctx.request.body.x)
  exec(context.request.query)
  exec(event.body)
  exec(evt.queryStringParameters.q)
  exec(event.multiValueQueryStringParameters)
  exec(event.pathParameters.id)
  exec(reqs.query.a)
  exec(req?.query.a)
  exec(x.req.query)
  exec(req.query?.a)
  exec(res.query.a)
  exec('literal')
  exec(request.foo)
  exec(event.headers)
});
app.post('/z', async (req, res) => {
  exec(parseInt(req.query.a))
  exec(parseFloat(req.query.a))
  exec(Number(req.query.a))
  exec(Number.parseInt(req.query.a))
  exec(Number.parseFloat(req.query.a))
});
