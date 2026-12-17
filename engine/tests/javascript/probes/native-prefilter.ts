function wrapped(req: Request, res: Response) {
  const value = req.query.field;
  (res.send)(value);
  (http.get)(value);
  ((fetch))(value);
  new (RegExp)(value);
  res.send((req.get)('value'));
}

function clean(req: Request, res: Response) {
  const example = 'fixture';
  (res.send)(example);
  (http.get)(example);
  ((fetch))(example);
  new (RegExp)(example);
  res.send((notRequest.get)('value'));
}

function forms(req: Request, response: Response, res: Response) {
  const data = req.query.value;
  (response.end)(data);
  (response.end as (s: unknown) => void)(data);
  response.end!(data);
  (<(s: unknown) => void>response.end)(data);
  (response.end satisfies (s: unknown) => void)(data);
  (response).end(data);
  (req).body && response.end((req).body);
  (req.get as (s: string) => unknown)('fixture');
  response.end((req.get as (s: string) => unknown)('fixture'));
  response.end(req.get!('fixture'));
  response.end((req.get satisfies (s: string) => unknown)('fixture'));
  response?.end(data);
  response.end?.(data);
  response!.end(data);
  (res?.end)(data);
  (res.end)?.(data);
  (res as Response).end(data);
  (<Response>res).end(data);
  (res satisfies Response).end(data);
  ((res)).end(data);
  (req!).get('fixture');
  response.end((req!).get('fixture'));
  response.end((req as Request).get('fixture'));
  ((window).document).write(location.hash);
}
