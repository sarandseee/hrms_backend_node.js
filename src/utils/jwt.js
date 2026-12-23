import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { SignJWT, jwtVerify, importPKCS8, importSPKI, exportJWK, createLocalJWKSet } from 'jose';
import { env } from '../config/env.js';

let keyState = null;

async function ensureKeyPair() {
  if (keyState) return keyState;

  const privPath = path.join(env.jwt.keyDir, 'rsa-private.pem');
  const pubPath = path.join(env.jwt.keyDir, 'rsa-public.pem');
  const kidPath = path.join(env.jwt.keyDir, 'rsa-kid.txt');

  let privatePem;
  let publicPem;
  let kid;

  try {
    privatePem = await fs.readFile(privPath, 'utf8');
    publicPem = await fs.readFile(pubPath, 'utf8');
    kid = (await fs.readFile(kidPath, 'utf8')).trim();
  } catch {
    await fs.mkdir(env.jwt.keyDir, { recursive: true });
    const pair = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    privatePem = pair.privateKey;
    publicPem = pair.publicKey;
    kid = `hrms-${crypto.randomUUID().slice(0, 8)}`;
    await fs.writeFile(privPath, privatePem, { mode: 0o600 });
    await fs.writeFile(pubPath, publicPem, { mode: 0o644 });
    await fs.writeFile(kidPath, kid, { mode: 0o644 });
  }

  const privateKey = await importPKCS8(privatePem, 'RS256');
  const publicKey = await importSPKI(publicPem, 'RS256');
  const jwk = await exportJWK(publicKey);
  jwk.use = 'sig';
  jwk.alg = 'RS256';
  jwk.kid = kid;

  const jwks = { keys: [jwk] };
  const verifySet = createLocalJWKSet(jwks);

  keyState = { privateKey, publicKey, kid, jwks, verifySet };
  return keyState;
}

export async function getJwks() {
  const state = await ensureKeyPair();
  return state.jwks;
}

export async function issueAccessToken({ userId, email, sessionId, mfaVerified }) {
  const state = await ensureKeyPair();
  const expiresInSeconds = env.jwt.accessTokenMinutes * 60;
  return new SignJWT({
    email,
    sid: sessionId,
    mfa: Boolean(mfaVerified),
  })
    .setProtectedHeader({ alg: 'RS256', kid: state.kid })
    .setIssuer(env.jwt.issuer)
    .setSubject(String(userId))
    .setIssuedAt()
    .setExpirationTime(`${expiresInSeconds}s`)
    .sign(state.privateKey);
}

export async function verifyAccessToken(token) {
  const state = await ensureKeyPair();
  const { payload } = await jwtVerify(token, state.verifySet, {
    issuer: env.jwt.issuer,
  });
  return payload;
}

export function accessTokenSeconds() {
  return env.jwt.accessTokenMinutes * 60;
}

export function newRefreshToken() {
  return crypto.randomBytes(48).toString('base64url');
}

export function hashToken(token) {
  return crypto.createHash('sha256').update(String(token), 'utf8').digest('hex');
}

export function generateOtpCode(digits = 6) {
  const max = 10 ** digits;
  const num = crypto.randomInt(0, max);
  return String(num).padStart(digits, '0');
}

export function hashRecoveryCode(code) {
  const normalized = String(code || '')
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '');
  return crypto
    .createHmac('sha256', env.auth.recoveryPepper)
    .update(normalized)
    .digest('hex');
}

export function generateRecoveryCodes(count = 8) {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const codes = [];
  for (let i = 0; i < count; i++) {
    let raw = '';
    for (let j = 0; j < 8; j++) {
      raw += chars[crypto.randomInt(0, chars.length)];
    }
    codes.push(`${raw.slice(0, 4)}-${raw.slice(4)}`);
  }
  return codes;
}

export function signHmacUrl(payloadString, secret) {
  const key = secret || runtimeSigningSecret;
  return crypto.createHmac('sha256', key).update(payloadString).digest('base64url');
}

export function verifyHmacUrl(payloadString, signature, secret) {
  const expected = signHmacUrl(payloadString, secret);
  const a = Buffer.from(expected);
  const b = Buffer.from(String(signature || ''));
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

const runtimeSigningSecret =
  env.storage.signingSecret || crypto.randomBytes(32).toString('base64url');
