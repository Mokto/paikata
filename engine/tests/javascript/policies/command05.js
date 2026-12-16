import { exec, execSync, execFile, execFileSync, spawn, spawnSync } from 'child_process';
import * as cp from 'node:child_process';
import cpd from 'child_process';
const req2 = require('child_process');
const { exec: run } = require('node:child_process');
const shell = require('shelljs');
const execa = require('execa');
app.post('/s', async (req, res) => {
  run(req.query.a)
  run(req.body)
  run(req.params.id)
  run(req.headers['x'])
  run(req.cookies.c)
  run(req.signedCookies.s)
  run(req.url)
  run(req.originalUrl)
  run(req.path)
  run(req.payload.p)
  run(req.nextUrl)
  run(req.get('x'))
  run(req.header('x'))
  run(req.param('x'))
  run(await req.json())
  run(await req.text())
  run(await req.formData())
  run(request.query.a)
  run(ctx.query.a)
  run(ctx.request.body.x)
  run(context.request.query)
  run(event.body)
  run(evt.queryStringParameters.q)
  run(event.multiValueQueryStringParameters)
  run(event.pathParameters.id)
  run(reqs.query.a)
  run(req?.query.a)
  run(x.req.query)
  run(req.query?.a)
  run(res.query.a)
  run('literal')
  run(request.foo)
  run(event.headers)
});
app.post('/z', async (req, res) => {
  run(parseInt(req.query.a))
  run(parseFloat(req.query.a))
  run(Number(req.query.a))
  run(Number.parseInt(req.query.a))
  run(Number.parseFloat(req.query.a))
});
