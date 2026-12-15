import https from 'node:https';
import * as tls from 'tls';

// ruleid: node-global-tls
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
// ok: node-global-tls
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '1';

// ruleid: node-https-agent-tls
export const insecure = new https.Agent({ keepAlive: true, rejectUnauthorized: false });
// ok: node-https-agent-tls
export const pinned = new https.Agent({ keepAlive: true, ca: process.env.CA_BUNDLE });
// ruleid: node-https-legacy-minimum
export const legacy = new https.Agent({ minVersion: 'TLSv1.1' });
// ok: node-https-legacy-minimum
export const modern = new https.Agent({ minVersion: 'TLSv1.2' });

export function call(url: string, done: () => void) {
  // ruleid: node-https-request-tls
  https.get(url, { rejectUnauthorized: false }, done);
  // ok: node-https-request-tls
  https.request(url, { rejectUnauthorized: true }, done);
  // ruleid: node-tls-client
  tls.connect(443, { host: 'example.invalid', rejectUnauthorized: false });
  // ok: node-tls-client, node-tls-options-unverified
  tls.connect(443, { host: 'example.invalid', servername: 'example.invalid' });
  // ok: node-tls-options-unverified
  const unrelated = { reject: false, rejectUnauthorizedReason: 'none' };
  return unrelated;
}
