const crypto = require('crypto');

function etag(body) {
  // ruleid: node-weak-hash
  return crypto.createHash('md5').update(body).digest('hex');
}

function sign(payload, key) {
  // ruleid: node-weak-hash
  return crypto.createHmac('sha1', key).update(payload).digest('hex');
}

function digest(body) {
  // ok: node-weak-hash
  return crypto.createHash('sha256').update(body).digest('hex');
}

function storePassword(user, password) {
  // ruleid: node-password-fast-hash
  user.hash = crypto.createHash('sha256').update(password).digest('hex');
  // ruleid: node-password-fast-hash, node-weak-hash
  user.legacy = crypto.createHash('md5').update(user.password).digest('hex');
  // ok: node-password-fast-hash
  user.hash = crypto.scryptSync(password, user.salt, 64).toString('hex');
}

function encrypt(key, iv, data) {
  // ruleid: node-weak-cipher
  const legacy = crypto.createCipher('aes-256-cbc', key);
  // ruleid: node-weak-cipher
  const des = crypto.createCipheriv('des-ede3-cbc', key, iv);
  // ruleid: node-weak-cipher
  const ecb = crypto.createCipheriv('aes-128-ecb', key, null);
  // ok: node-weak-cipher
  const gcm = crypto.createCipheriv('aes-256-gcm', key, iv);
  return [legacy, des, ecb, gcm].map((c) => c.update(data));
}

function tokens() {
  // ruleid: node-insecure-random
  const resetToken = Math.random().toString(36).slice(2);
  // ruleid: node-insecure-random
  const session = { sessionId: Math.floor(Math.random() * 1e9) };
  // ok: node-insecure-random
  const apiToken = crypto.randomBytes(32).toString('hex');
  // ok: node-insecure-random
  const jitter = Math.random() * 100;
  return [resetToken, session, apiToken, jitter];
}
