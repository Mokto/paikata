import { exec, execSync, execFile, execFileSync, spawn, spawnSync } from 'child_process';
import * as cp from 'node:child_process';
import cpd from 'child_process';
const req2 = require('child_process');
const { exec: run } = require('node:child_process');
const shell = require('shelljs');
const execa = require('execa');
app.post('/s', async (req, res) => {
  fork(req.query.a)
  fork(req.body)
  fork(req.params.id)
  fork(req.headers['x'])
  fork(req.cookies.c)
  fork(req.signedCookies.s)
  fork(req.url)
  fork(req.originalUrl)
  fork(req.path)
  fork(req.payload.p)
  fork(req.nextUrl)
  fork(req.get('x'))
  fork(req.header('x'))
  fork(req.param('x'))
  fork(await req.json())
  fork(await req.text())
  fork(await req.formData())
  fork(request.query.a)
  fork(ctx.query.a)
  fork(ctx.request.body.x)
  fork(context.request.query)
  fork(event.body)
  fork(evt.queryStringParameters.q)
  fork(event.multiValueQueryStringParameters)
  fork(event.pathParameters.id)
  fork(reqs.query.a)
  fork(req?.query.a)
  fork(x.req.query)
  fork(req.query?.a)
  fork(res.query.a)
  fork('literal')
  fork(request.foo)
  fork(event.headers)
});
app.post('/z', async (req, res) => {
  fork(parseInt(req.query.a))
  fork(parseFloat(req.query.a))
  fork(Number(req.query.a))
  fork(Number.parseInt(req.query.a))
  fork(Number.parseFloat(req.query.a))
});
