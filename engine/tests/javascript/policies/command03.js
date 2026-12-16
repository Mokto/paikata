import { exec, execSync, execFile, execFileSync, spawn, spawnSync } from 'child_process';
import * as cp from 'node:child_process';
import cpd from 'child_process';
const req2 = require('child_process');
const { exec: run } = require('node:child_process');
const shell = require('shelljs');
const execa = require('execa');
app.post('/s', async (req, res) => {
  cpd.spawn(req.query.a)
  cpd.spawn(req.body)
  cpd.spawn(req.params.id)
  cpd.spawn(req.headers['x'])
  cpd.spawn(req.cookies.c)
  cpd.spawn(req.signedCookies.s)
  cpd.spawn(req.url)
  cpd.spawn(req.originalUrl)
  cpd.spawn(req.path)
  cpd.spawn(req.payload.p)
  cpd.spawn(req.nextUrl)
  cpd.spawn(req.get('x'))
  cpd.spawn(req.header('x'))
  cpd.spawn(req.param('x'))
  cpd.spawn(await req.json())
  cpd.spawn(await req.text())
  cpd.spawn(await req.formData())
  cpd.spawn(request.query.a)
  cpd.spawn(ctx.query.a)
  cpd.spawn(ctx.request.body.x)
  cpd.spawn(context.request.query)
  cpd.spawn(event.body)
  cpd.spawn(evt.queryStringParameters.q)
  cpd.spawn(event.multiValueQueryStringParameters)
  cpd.spawn(event.pathParameters.id)
  cpd.spawn(reqs.query.a)
  cpd.spawn(req?.query.a)
  cpd.spawn(x.req.query)
  cpd.spawn(req.query?.a)
  cpd.spawn(res.query.a)
  cpd.spawn('literal')
  cpd.spawn(request.foo)
  cpd.spawn(event.headers)
});
app.post('/z', async (req, res) => {
  cpd.spawn(parseInt(req.query.a))
  cpd.spawn(parseFloat(req.query.a))
  cpd.spawn(Number(req.query.a))
  cpd.spawn(Number.parseInt(req.query.a))
  cpd.spawn(Number.parseFloat(req.query.a))
});
