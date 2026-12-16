import * as fs from 'fs';
class A {
  a(@/* x */Body() name: string) {
    return fs.readFileSync(name);
  }
  b(name: string) {
    return fs.readFileSync(name);
  }
}
