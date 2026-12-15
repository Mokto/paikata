import { execSync } from 'node:child_process';
import * as childProcess from 'child_process';
import { Controller, Get, Query, Body, Post } from '@nestjs/common';

@Controller('tools')
export class ToolsController {
  @Get('dig')
  dig(@Query('domain') domain: string) {
    // ruleid: node-command-injection
    return execSync(`dig ${domain}`).toString();
  }

  @Post('run')
  run(@Body() body: { task: string }) {
    // ruleid: node-command-injection
    childProcess.exec(body.task);
    // ok: node-command-injection
    childProcess.execFile('/usr/bin/task', [body.task]);
  }
}

export async function GET(request: Request) {
  const url = new URL(request.url);
  // ruleid: node-command-injection
  execSync('whois ' + url.searchParams.get('q'));
}

// A function named exec from another module is not a shell.
import { exec as runQuery } from './db';
export function handler(req: any) {
  // ok: node-command-injection
  runQuery(req.query.sql);
}
