function a(req) {
  const cp = require('child_process');
  cp.exec(req.query.c);
}
function b(req) {
  cp.exec(req.query.c);
}
