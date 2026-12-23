import { Router } from 'express';
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} from '@simplewebauthn/server';
import { query } from '../../db/pool.js';
import { env } from '../../config/env.js';
import { asyncHandler } from '../../middleware/errors.js';
import { requireAuth, requireMfa, recordSecurityLog } from '../../middleware/auth.js';
import { getClientInfo } from '../../utils/userAgent.js';
import { findUserByEmail, findUserById, openSessionAndIssueTokens } from './authService.js';

// In-memory challenge cache (TTL 5 minutes)
const challenges = new Map();
function saveChallenge(key, challenge, meta = {}) {
  challenges.set(key, { challenge, meta, expiresAt: Date.now() + 5 * 60 * 1000 });
}
function popChallenge(key) {
  const entry = challenges.get(key);
  challenges.delete(key);
  if (!entry || entry.expiresAt < Date.now()) return null;
  return entry;
}

export const passkeyPublicRouter = Router();

passkeyPublicRouter.post(
  '/options',
  asyncHandler(async (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    let allowCredentials = [];
    let userId = null;

    if (email) {
      const user = await findUserByEmail(email);
      if (user) {
        userId = user.id;
        const pkRes = await query(
          'SELECT credential_id, transports FROM public.user_passkeys WHERE user_id = $1',
          [user.id]
        );
        allowCredentials = pkRes.rows.map((p) => ({
          id: p.credential_id,
          transports: Array.isArray(p.transports) ? p.transports : undefined,
        }));
      }
    }

    const options = await generateAuthenticationOptions({
      rpID: env.auth.webauthnRpId,
      userVerification: 'preferred',
      allowCredentials,
    });

    const key = email || `anon:${options.challenge}`;
    saveChallenge(key, options.challenge, { userId, email });
    return res.json({ success: true, options, challengeKey: key });
  })
);

passkeyPublicRouter.post(
  '/verify',
  asyncHandler(async (req, res) => {
    const credential = req.body?.credential || req.body?.response || req.body;
    const key = req.body?.challengeKey || String(req.body?.email || '').trim().toLowerCase();
    const entry = popChallenge(key);
    if (!entry) {
      return res.json({ success: false, message: 'Passkey challenge expired. Please try again.' });
    }

    const credId = credential?.id;
    const pkRes = await query('SELECT * FROM public.user_passkeys WHERE credential_id = $1 LIMIT 1', [credId]);
    if (pkRes.rows.length === 0) {
      return res.json({ success: false, message: 'Passkey not recognized.' });
    }
    const pk = pkRes.rows[0];

    const verification = await verifyAuthenticationResponse({
      response: credential,
      expectedChallenge: entry.challenge,
      expectedOrigin: env.auth.webauthnOrigins,
      expectedRPID: env.auth.webauthnRpId,
      credential: {
        id: pk.credential_id,
        publicKey: Buffer.from(pk.public_key, 'base64url'),
        counter: Number(pk.sign_count || 0),
        transports: Array.isArray(pk.transports) ? pk.transports : undefined,
      },
    });

    if (!verification.verified) {
      return res.json({ success: false, message: 'Passkey verification failed.' });
    }

    await query(
      'UPDATE public.user_passkeys SET sign_count = $1, updated_at = NOW() WHERE id = $2',
      [verification.authenticationInfo.newCounter, pk.id]
    );

    const user = await findUserById(pk.user_id);
    const result = await openSessionAndIssueTokens(user, getClientInfo(req), true);
    await recordSecurityLog(user.id, 'passkey_login', `Signed in with passkey "${pk.name}".`);
    return res.json(result);
  })
);

export const passkeyResourceRouter = Router();
passkeyResourceRouter.use(requireAuth, requireMfa);

passkeyResourceRouter.get(
  '/',
  asyncHandler(async (req, res) => {
    const resDb = await query(
      `SELECT id, credential_id AS "credentialId", name, device_type AS "deviceType",
              sign_count AS "signCount", transports, backup_eligible AS "backupEligible",
              backup_state AS "backupState", status, created_at AS "createdAt", updated_at AS "updatedAt"
         FROM public.user_passkeys
        WHERE user_id = $1
        ORDER BY created_at DESC`,
      [req.auth.userId]
    );
    return res.json({ success: true, passkeys: resDb.rows });
  })
);

passkeyResourceRouter.get(
  '/logs',
  asyncHandler(async (req, res) => {
    const resDb = await query(
      `SELECT id, event_type AS "eventType", description, created_at AS "createdAt"
         FROM public.security_logs
        WHERE user_id = $1 AND event_type ILIKE '%passkey%'
        ORDER BY created_at DESC
        LIMIT 50`,
      [req.auth.userId]
    );
    return res.json({ success: true, logs: resDb.rows });
  })
);

passkeyResourceRouter.post(
  '/registration/options',
  asyncHandler(async (req, res) => {
    const user = await findUserById(req.auth.userId);
    const existing = await query('SELECT credential_id, transports FROM public.user_passkeys WHERE user_id = $1', [
      req.auth.userId,
    ]);

    const options = await generateRegistrationOptions({
      rpName: env.auth.webauthnRpName,
      rpID: env.auth.webauthnRpId,
      userName: user.email,
      userDisplayName: user.full_name || user.email,
      attestationType: 'none',
      excludeCredentials: existing.rows.map((p) => ({
        id: p.credential_id,
        transports: Array.isArray(p.transports) ? p.transports : undefined,
      })),
    });

    saveChallenge(`reg:${req.auth.userId}`, options.challenge);
    return res.json({ success: true, options });
  })
);

passkeyResourceRouter.post(
  '/registration/verify',
  asyncHandler(async (req, res) => {
    const entry = popChallenge(`reg:${req.auth.userId}`);
    if (!entry) {
      return res.json({ success: false, message: 'Registration session expired. Please try again.' });
    }
    const credential = req.body?.credential || req.body?.response || req.body;
    const name = String(req.body?.name || 'My Passkey').trim().slice(0, 50);

    const verification = await verifyRegistrationResponse({
      response: credential,
      expectedChallenge: entry.challenge,
      expectedOrigin: env.auth.webauthnOrigins,
      expectedRPID: env.auth.webauthnRpId,
    });

    if (!verification.verified || !verification.registrationInfo) {
      return res.json({ success: false, message: 'Passkey registration failed.' });
    }

    const info = verification.registrationInfo;
    const credId = info.credential.id;
    const pubKey = Buffer.from(info.credential.publicKey).toString('base64url');
    const transports = credential?.response?.transports || [];

    const ins = await query(
      `INSERT INTO public.user_passkeys
        (user_id, credential_id, public_key, name, device_type, sign_count, transports, aaguid, backup_eligible, backup_state, status)
       VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $10, 'active')
       RETURNING id, name, device_type AS "deviceType", created_at AS "createdAt"`,
      [
        req.auth.userId,
        credId,
        pubKey,
        name,
        info.credentialDeviceType || 'multiDevice',
        info.credential.counter || 0,
        JSON.stringify(transports),
        info.aaguid || null,
        Boolean(info.credentialBackedUp),
        Boolean(info.credentialBackedUp),
      ]
    );
    await recordSecurityLog(req.auth.userId, 'passkey_added', `Registered passkey "${name}".`);
    return res.json({ success: true, passkey: ins.rows[0] });
  })
);

passkeyResourceRouter.put(
  '/:id',
  asyncHandler(async (req, res) => {
    const name = String(req.body?.name || '').trim().slice(0, 50);
    if (!name) return res.json({ success: false, message: 'Name is required.' });
    const upd = await query(
      'UPDATE public.user_passkeys SET name = $1, updated_at = NOW() WHERE id = $2 AND user_id = $3 RETURNING id',
      [name, req.params.id, req.auth.userId]
    );
    if (upd.rows.length === 0) return res.json({ success: false, message: 'Passkey not found.' });
    return res.json({ success: true });
  })
);

passkeyResourceRouter.delete(
  '/:id',
  asyncHandler(async (req, res) => {
    const del = await query(
      'DELETE FROM public.user_passkeys WHERE id = $1 AND user_id = $2 RETURNING name',
      [req.params.id, req.auth.userId]
    );
    if (del.rows.length === 0) return res.json({ success: false, message: 'Passkey not found.' });
    await recordSecurityLog(req.auth.userId, 'passkey_removed', `Removed passkey "${del.rows[0].name}".`);
    return res.json({ success: true });
  })
);
