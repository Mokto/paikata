import { exec, execSync, execFile, execFileSync, spawn, spawnSync } from 'child_process';
import * as cp from 'node:child_process';
import cpd from 'child_process';
const req2 = require('child_process');
const { exec: run } = require('node:child_process');
const shell = require('shelljs');
const execa = require('execa');
app.post('/s', async (req, res) => {
  shell.exec(req.query.a)
  shell.exec(req.body)
  shell.exec(req.params.id)
  shell.exec(req.headers['x'])
  shell.exec(req.cookies.c)
  shell.exec(req.signedCookies.s)
  shell.exec(req.url)
  shell.exec(req.originalUrl)
  shell.exec(req.path)
  shell.exec(req.payload.p)
  shell.exec(req.nextUrl)
  shell.exec(req.get('x'))
  shell.exec(req.header('x'))
  shell.exec(req.param('x'))
  shell.exec(await req.json())
  shell.exec(await req.text())
  shell.exec(await req.formData())
  shell.exec(request.query.a)
  shell.exec(ctx.query.a)
  shell.exec(ctx.request.body.x)
  shell.exec(context.request.query)
  shell.exec(event.body)
  shell.exec(evt.queryStringParameters.q)
  shell.exec(event.multiValueQueryStringParameters)
  shell.exec(event.pathParameters.id)
  shell.exec(reqs.query.a)
  shell.exec(req?.query.a)
  shell.exec(x.req.query)
  shell.exec(req.query?.a)
  shell.exec(res.query.a)
  shell.exec('literal')
  shell.exec(request.foo)
  shell.exec(event.headers)
});
app.post('/z', async (req, res) => {
  shell.exec(parseInt(req.query.a))
  shell.exec(parseFloat(req.query.a))
  shell.exec(Number(req.query.a))
  shell.exec(Number.parseInt(req.query.a))
  shell.exec(Number.parseFloat(req.query.a))
});
