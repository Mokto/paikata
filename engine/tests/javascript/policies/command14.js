import { exec, execSync, execFile, execFileSync, spawn, spawnSync } from 'child_process';
import * as cp from 'node:child_process';
import cpd from 'child_process';
const req2 = require('child_process');
const { exec: run } = require('node:child_process');
const shell = require('shelljs');
const execa = require('execa');
app.post('/s', async (req, res) => {
  execaCommandSync(req.query.a)
  execaCommandSync(req.body)
  execaCommandSync(req.params.id)
  execaCommandSync(req.headers['x'])
  execaCommandSync(req.cookies.c)
  execaCommandSync(req.signedCookies.s)
  execaCommandSync(req.url)
  execaCommandSync(req.originalUrl)
  execaCommandSync(req.path)
  execaCommandSync(req.payload.p)
  execaCommandSync(req.nextUrl)
  execaCommandSync(req.get('x'))
  execaCommandSync(req.header('x'))
  execaCommandSync(req.param('x'))
  execaCommandSync(await req.json())
  execaCommandSync(await req.text())
  execaCommandSync(await req.formData())
  execaCommandSync(request.query.a)
  execaCommandSync(ctx.query.a)
  execaCommandSync(ctx.request.body.x)
  execaCommandSync(context.request.query)
  execaCommandSync(event.body)
  execaCommandSync(evt.queryStringParameters.q)
  execaCommandSync(event.multiValueQueryStringParameters)
  execaCommandSync(event.pathParameters.id)
  execaCommandSync(reqs.query.a)
  execaCommandSync(req?.query.a)
  execaCommandSync(x.req.query)
  execaCommandSync(req.query?.a)
  execaCommandSync(res.query.a)
  execaCommandSync('literal')
  execaCommandSync(request.foo)
  execaCommandSync(event.headers)
});
app.post('/z', async (req, res) => {
  execaCommandSync(parseInt(req.query.a))
  execaCommandSync(parseFloat(req.query.a))
  execaCommandSync(Number(req.query.a))
  execaCommandSync(Number.parseInt(req.query.a))
  execaCommandSync(Number.parseFloat(req.query.a))
});
