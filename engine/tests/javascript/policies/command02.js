import { exec, execSync, execFile, execFileSync, spawn, spawnSync } from 'child_process';
import * as cp from 'node:child_process';
import cpd from 'child_process';
const req2 = require('child_process');
const { exec: run } = require('node:child_process');
const shell = require('shelljs');
const execa = require('execa');
app.post('/s', async (req, res) => {
  cp.exec(req.query.a)
  cp.exec(req.body)
  cp.exec(req.params.id)
  cp.exec(req.headers['x'])
  cp.exec(req.cookies.c)
  cp.exec(req.signedCookies.s)
  cp.exec(req.url)
  cp.exec(req.originalUrl)
  cp.exec(req.path)
  cp.exec(req.payload.p)
  cp.exec(req.nextUrl)
  cp.exec(req.get('x'))
  cp.exec(req.header('x'))
  cp.exec(req.param('x'))
  cp.exec(await req.json())
  cp.exec(await req.text())
  cp.exec(await req.formData())
  cp.exec(request.query.a)
  cp.exec(ctx.query.a)
  cp.exec(ctx.request.body.x)
  cp.exec(context.request.query)
  cp.exec(event.body)
  cp.exec(evt.queryStringParameters.q)
  cp.exec(event.multiValueQueryStringParameters)
  cp.exec(event.pathParameters.id)
  cp.exec(reqs.query.a)
  cp.exec(req?.query.a)
  cp.exec(x.req.query)
  cp.exec(req.query?.a)
  cp.exec(res.query.a)
  cp.exec('literal')
  cp.exec(request.foo)
  cp.exec(event.headers)
});
app.post('/z', async (req, res) => {
  cp.exec(parseInt(req.query.a))
  cp.exec(parseFloat(req.query.a))
  cp.exec(Number(req.query.a))
  cp.exec(Number.parseInt(req.query.a))
  cp.exec(Number.parseFloat(req.query.a))
});
