import { exec, execSync, execFile, execFileSync, spawn, spawnSync } from 'child_process';
import * as cp from 'node:child_process';
import cpd from 'child_process';
const req2 = require('child_process');
const { exec: run } = require('node:child_process');
const shell = require('shelljs');
const execa = require('execa');
app.post('/s', async (req, res) => {
  execaCommand(req.query.a)
  execaCommand(req.body)
  execaCommand(req.params.id)
  execaCommand(req.headers['x'])
  execaCommand(req.cookies.c)
  execaCommand(req.signedCookies.s)
  execaCommand(req.url)
  execaCommand(req.originalUrl)
  execaCommand(req.path)
  execaCommand(req.payload.p)
  execaCommand(req.nextUrl)
  execaCommand(req.get('x'))
  execaCommand(req.header('x'))
  execaCommand(req.param('x'))
  execaCommand(await req.json())
  execaCommand(await req.text())
  execaCommand(await req.formData())
  execaCommand(request.query.a)
  execaCommand(ctx.query.a)
  execaCommand(ctx.request.body.x)
  execaCommand(context.request.query)
  execaCommand(event.body)
  execaCommand(evt.queryStringParameters.q)
  execaCommand(event.multiValueQueryStringParameters)
  execaCommand(event.pathParameters.id)
  execaCommand(reqs.query.a)
  execaCommand(req?.query.a)
  execaCommand(x.req.query)
  execaCommand(req.query?.a)
  execaCommand(res.query.a)
  execaCommand('literal')
  execaCommand(request.foo)
  execaCommand(event.headers)
});
app.post('/z', async (req, res) => {
  execaCommand(parseInt(req.query.a))
  execaCommand(parseFloat(req.query.a))
  execaCommand(Number(req.query.a))
  execaCommand(Number.parseInt(req.query.a))
  execaCommand(Number.parseFloat(req.query.a))
});
