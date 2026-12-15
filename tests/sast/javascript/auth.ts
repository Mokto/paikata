import jwt from 'jsonwebtoken';
import session from 'express-session';
import cookieParser from 'cookie-parser';
import cors from 'cors';
import helmet from 'helmet';
import express from 'express';

const app = express();

export function issue(user: { id: string }) {
  // ruleid: jwt-hardcoded-secret
  return jwt.sign({ sub: user.id }, 'super-secret-signing-key', { expiresIn: '1h' });
}

export function check(token: string) {
  // ok: jwt-hardcoded-secret
  const claims = jwt.verify(token, process.env.JWT_SECRET as string, { algorithms: ['HS256'] });
  // ruleid: jwt-none-algorithm
  jwt.verify(token, key, { algorithms: ['HS256', 'none'] });
  // ruleid: jwt-ignore-expiration
  jwt.verify(token, key, { ignoreExpiration: true });
  // ok: jwt-ignore-expiration, jwt-none-algorithm
  jwt.verify(token, key, { algorithms: ['RS256'], maxAge: '15m' });
  return claims;
}

// ruleid: express-session-hardcoded-secret
app.use(session({ secret: 'keyboard cat', resave: false, saveUninitialized: false }));
// ok: express-session-hardcoded-secret
app.use(session({ secret: process.env.SESSION_SECRET!, cookie: { secure: true, httpOnly: true } }));
// ruleid: express-session-hardcoded-secret
app.use(cookieParser('cookie-signing-secret'));

// ruleid: node-cookie-insecure
app.use(session({ secret: process.env.SESSION_SECRET!, cookie: { secure: false } }));

app.post('/login', (req, res) => {
  // ruleid: node-cookie-insecure
  res.cookie('sid', makeId(), { httpOnly: false, secure: true });
  // ok: node-cookie-insecure
  res.cookie('sid', makeId(), { httpOnly: true, secure: true, sameSite: 'lax' });
  res.end();
});

// ruleid: express-cors-any-origin-credentials
app.use(cors({ origin: true, credentials: true }));
// ok: express-cors-any-origin-credentials
app.use(cors({ origin: ['https://app.example.invalid'], credentials: true }));
// ok: express-cors-any-origin-credentials
app.use(cors({ origin: true }));

app.use((req, res, next) => {
  // ruleid: express-cors-any-origin-credentials
  res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  next();
});

// ruleid: helmet-protection-disabled
app.use(helmet({ contentSecurityPolicy: false }));
// ok: helmet-protection-disabled
app.use(helmet({ crossOriginEmbedderPolicy: false }));
