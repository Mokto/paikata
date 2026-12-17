import { readFile as loadFixture, readFileSync, statSync } from 'node:fs';

function callbacks(req: any, res: any) {
  const data = req.query.value;
  [data].find(x => { statSync(x); res.end(x); });
  [data].forEach(x => res.end(x));
  [req.query.value].forEach(x => res.end(x));
  makeList(data).forEach(x => res.end(x));
  req.query.list.forEach(x => res.end(x));
  req.get('items').map(x => res.end(x));
  const list = req.query.list;
  list.map(x => res.end(x));
  list.then(x => res.end(x));
  res.end(list.map(() => 'fixture'));
  res.end(other.map(() => list));
  res.end(other.then(() => list));
  res.end(loadFixture(data));
  res.end(readFileSync(data));
  res.end(readFile(data));
  const box = { innocent: 'fixture' };
  each(() => { box.field = data; });
  res.end(box.field);
  res.end(box.innocent);
  const shadow = {};
  each(() => { const shadow = {}; shadow.field = data; });
  res.end(shadow.field);
}

function deletion(req: any, res: any) {
  const obj = { other: 'fixture' };
  obj.field = req.body.value;
  delete obj.field;
  res.end(obj.field);
  res.end(obj.other);
  res.end(delete req.query.value);
  res.end(delete obj.other);
}

function makeContext(ctx: Context, res: any) {
  const copy = Object.create(ctx);
  copy.body = ctx.request.body;
  res.end(ctx);
  res.end(ctx.request);
  res.end(copy);
  return copy;
}
function handler(ctx: Context, res: any) {
  res.end(makeContext(ctx, res));
  res.end(ctx);
  const { arbitrary } = ctx.request;
  res.end(arbitrary);
  const input = ctx.request.body;
  res.end(makeContext(input, res));
}
