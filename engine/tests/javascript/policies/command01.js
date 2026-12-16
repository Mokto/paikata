import { exec, execSync, execFile, execFileSync, spawn, spawnSync } from 'child_process';
import * as cp from 'node:child_process';
import cpd from 'child_process';
const req2 = require('child_process');
const { exec: run } = require('node:child_process');
const shell = require('shelljs');
const execa = require('execa');
app.post('/s', async (req, res) => {
  execSync(req.query.a)
  execSync(req.body)
  execSync(req.params.id)
  execSync(req.headers['x'])
  execSync(req.cookies.c)
  execSync(req.signedCookies.s)
  execSync(req.url)
  execSync(req.originalUrl)
  execSync(req.path)
  execSync(req.payload.p)
  execSync(req.nextUrl)
  execSync(req.get('x'))
  execSync(req.header('x'))
  execSync(req.param('x'))
  execSync(await req.json())
  execSync(await req.text())
  execSync(await req.formData())
  execSync(request.query.a)
  execSync(ctx.query.a)
  execSync(ctx.request.body.x)
  execSync(context.request.query)
  execSync(event.body)
  execSync(evt.queryStringParameters.q)
  execSync(event.multiValueQueryStringParameters)
  execSync(event.pathParameters.id)
  execSync(reqs.query.a)
  execSync(req?.query.a)
  execSync(x.req.query)
  execSync(req.query?.a)
  execSync(res.query.a)
  execSync('literal')
  execSync(request.foo)
  execSync(event.headers)
});
app.post('/z', async (req, res) => {
  execSync(parseInt(req.query.a))
  execSync(parseFloat(req.query.a))
  execSync(Number(req.query.a))
  execSync(Number.parseInt(req.query.a))
  execSync(Number.parseFloat(req.query.a))
});
