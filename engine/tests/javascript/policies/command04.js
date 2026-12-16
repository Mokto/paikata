import { exec, execSync, execFile, execFileSync, spawn, spawnSync } from 'child_process';
import * as cp from 'node:child_process';
import cpd from 'child_process';
const req2 = require('child_process');
const { exec: run } = require('node:child_process');
const shell = require('shelljs');
const execa = require('execa');
app.post('/s', async (req, res) => {
  req2.execFileSync(req.query.a)
  req2.execFileSync(req.body)
  req2.execFileSync(req.params.id)
  req2.execFileSync(req.headers['x'])
  req2.execFileSync(req.cookies.c)
  req2.execFileSync(req.signedCookies.s)
  req2.execFileSync(req.url)
  req2.execFileSync(req.originalUrl)
  req2.execFileSync(req.path)
  req2.execFileSync(req.payload.p)
  req2.execFileSync(req.nextUrl)
  req2.execFileSync(req.get('x'))
  req2.execFileSync(req.header('x'))
  req2.execFileSync(req.param('x'))
  req2.execFileSync(await req.json())
  req2.execFileSync(await req.text())
  req2.execFileSync(await req.formData())
  req2.execFileSync(request.query.a)
  req2.execFileSync(ctx.query.a)
  req2.execFileSync(ctx.request.body.x)
  req2.execFileSync(context.request.query)
  req2.execFileSync(event.body)
  req2.execFileSync(evt.queryStringParameters.q)
  req2.execFileSync(event.multiValueQueryStringParameters)
  req2.execFileSync(event.pathParameters.id)
  req2.execFileSync(reqs.query.a)
  req2.execFileSync(req?.query.a)
  req2.execFileSync(x.req.query)
  req2.execFileSync(req.query?.a)
  req2.execFileSync(res.query.a)
  req2.execFileSync('literal')
  req2.execFileSync(request.foo)
  req2.execFileSync(event.headers)
});
app.post('/z', async (req, res) => {
  req2.execFileSync(parseInt(req.query.a))
  req2.execFileSync(parseFloat(req.query.a))
  req2.execFileSync(Number(req.query.a))
  req2.execFileSync(Number.parseInt(req.query.a))
  req2.execFileSync(Number.parseFloat(req.query.a))
});
