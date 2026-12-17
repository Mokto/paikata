function copyContext(ctx: Context, body: unknown) {
  const child = Object.create(ctx);
  child.request = Object.create(ctx.request);
  child.request.body = body;
  return child;
}
function dispatchContext(ctx: Context, response: Response) {
  const clean = copyContext(ctx, 'fixture');
  response.end(clean.request.body);
  const filled = copyContext(ctx, ctx.request.body);
  response.end(filled.request.body);
  response.end(ctx);
  response.end(ctx.request);
  response.end(ctx.request.body);
}
function dispatchThroughCallback(ctx: Context, response: Response) {
  const wrapped = ctx.request.body;
  [wrapped].map((item) => {
    const child = copyContext(ctx, item);
    response.end(child.request.body);
  });
  [wrapped].map(() => {
    const child = copyContext(ctx, 'fixture');
    response.end(child.request.body);
  });
}
