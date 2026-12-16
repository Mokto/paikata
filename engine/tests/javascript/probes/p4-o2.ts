class A {
  a(@Body name: string) { return fs.readFileSync(name); }
  b(@Body() name: string) { res.send(name); }
  c(@Body name: string) { res.send(name); }
  d(@Req() r: any) { res.send(r); }
  e(@Param('id') id: string) { res.send(id); }
}
function f(@Body() x) { res.send(x); }
