// Syntax that rules' whole-file pattern-regex anchors must still admit: comments and line breaks between a
// decorator's @ and its name, a comment after `new`, and a call that starts before the word it needs.
import * as fs from 'fs';
import { Controller, Get } from '@nestjs/common';

// ruleid: node-sensitive-logging
console.log('session', session.id, session.token);

@Controller('anchors')
export class Anchors {
  @Get('a')
  a(@/* inline */Body() name: string) {
    // ruleid: node-path-traversal
    return fs.readFileSync(name);
  }

  @Get('b')
  b(@ /* multi
       line */ Query() name: string) {
    // ruleid: node-path-traversal
    return fs.readFileSync(name);
  }
}

export function compile(source: string) {
  // ruleid: js-dynamic-function
  return new /* dynamic */ Function(source);
}
