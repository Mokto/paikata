import { exec, execSync, execFile, execFileSync, spawn, spawnSync } from 'child_process';
import * as cp from 'node:child_process';
import cpd from 'child_process';
const req2 = require('child_process');
const { exec: run } = require('node:child_process');
const shell = require('shelljs');
const execa = require('execa');
app.post('/s', async (req, res) => {
  execa.commandSync(req.query.a)
  execa.commandSync(req.body)
  execa.commandSync(req.params.id)
  execa.commandSync(req.headers['x'])
  execa.commandSync(req.cookies.c)
  execa.commandSync(req.signedCookies.s)
  execa.commandSync(req.url)
  execa.commandSync(req.originalUrl)
  execa.commandSync(req.path)
  execa.commandSync(req.payload.p)
  execa.commandSync(req.nextUrl)
  execa.commandSync(req.get('x'))
  execa.commandSync(req.header('x'))
  execa.commandSync(req.param('x'))
  execa.commandSync(await req.json())
  execa.commandSync(await req.text())
  execa.commandSync(await req.formData())
  execa.commandSync(request.query.a)
  execa.commandSync(ctx.query.a)
  execa.commandSync(ctx.request.body.x)
  execa.commandSync(context.request.query)
  execa.commandSync(event.body)
  execa.commandSync(evt.queryStringParameters.q)
  execa.commandSync(event.multiValueQueryStringParameters)
  execa.commandSync(event.pathParameters.id)
  execa.commandSync(reqs.query.a)
  execa.commandSync(req?.query.a)
  execa.commandSync(x.req.query)
  execa.commandSync(req.query?.a)
  execa.commandSync(res.query.a)
  execa.commandSync('literal')
  execa.commandSync(request.foo)
  execa.commandSync(event.headers)
});
app.post('/z', async (req, res) => {
  execa.commandSync(parseInt(req.query.a))
  execa.commandSync(parseFloat(req.query.a))
  execa.commandSync(Number(req.query.a))
  execa.commandSync(Number.parseInt(req.query.a))
  execa.commandSync(Number.parseFloat(req.query.a))
});
