import { exec, execSync, execFile, execFileSync, spawn, spawnSync } from 'child_process';
import * as cp from 'node:child_process';
import cpd from 'child_process';
const req2 = require('child_process');
const { exec: run } = require('node:child_process');
const shell = require('shelljs');
const execa = require('execa');
app.post('/s', async (req, res) => {
  execa.command(req.query.a)
  execa.command(req.body)
  execa.command(req.params.id)
  execa.command(req.headers['x'])
  execa.command(req.cookies.c)
  execa.command(req.signedCookies.s)
  execa.command(req.url)
  execa.command(req.originalUrl)
  execa.command(req.path)
  execa.command(req.payload.p)
  execa.command(req.nextUrl)
  execa.command(req.get('x'))
  execa.command(req.header('x'))
  execa.command(req.param('x'))
  execa.command(await req.json())
  execa.command(await req.text())
  execa.command(await req.formData())
  execa.command(request.query.a)
  execa.command(ctx.query.a)
  execa.command(ctx.request.body.x)
  execa.command(context.request.query)
  execa.command(event.body)
  execa.command(evt.queryStringParameters.q)
  execa.command(event.multiValueQueryStringParameters)
  execa.command(event.pathParameters.id)
  execa.command(reqs.query.a)
  execa.command(req?.query.a)
  execa.command(x.req.query)
  execa.command(req.query?.a)
  execa.command(res.query.a)
  execa.command('literal')
  execa.command(request.foo)
  execa.command(event.headers)
});
app.post('/z', async (req, res) => {
  execa.command(parseInt(req.query.a))
  execa.command(parseFloat(req.query.a))
  execa.command(Number(req.query.a))
  execa.command(Number.parseInt(req.query.a))
  execa.command(Number.parseFloat(req.query.a))
});
