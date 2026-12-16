import { exec } from 'child_process';
class C {
  @Get(':id')
  a(@Param('id') id: string, @Query() q, @Body() body: Dto, @Headers('x') h: string, @Req() r, @Request() rq) {
    exec(id);
    exec(q.cmd);
    exec(body.cmd);
    exec(h);
    exec(r.query.x);
    exec(rq.body);
  }
  @Post()
  b(@Body(new ValidationPipe()) body: Dto, @Param() params, other: string, @Custom() c) {
    exec(body.x);
    exec(params.id);
    exec(other);
    exec(c);
  }
  c(@Query('n', ParseIntPipe) n: number) { exec(String(n)); }
}
function free(@Body() body) { exec(body); }
