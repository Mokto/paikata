async function h(req, res) {
  const body = await req.json();
  res.send(body.x);
  const { searchParams } = new URL(req.url);
  res.send(searchParams.get('q'));
}
