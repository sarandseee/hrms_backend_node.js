import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import { authenticator } from 'otplib';
import { OAuth2Client } from 'google-auth-library';
import { query } from '../../db/pool.js';
import { env } from '../../config/env.js';
import {
  issueAccessToken,
  accessTokenSeconds,
  newRefreshToken,
  hashToken,
  generateOtpCode,
  hashRecoveryCode,
} from '../../utils/jwt.js';
import { sendMail, buildOtpEmailHtml } from '../../utils/mail.js';
import { getActiveCompany, recordSecurityLog } from '../../middleware/auth.js';

const googleClient = new OAuth2Client();

export const SELECT_USER_SQL = `
  SELECT u.id, u.email, u.encrypted_password AS password_hash,
         CASE WHEN u.raw_app_meta_data ->> 'provider' = 'google' THEN 'google' ELSE 'local' END AS auth_provider,
         u.email_confirmed_at AS email_verified_at,
         (u.deleted_at IS NULL) AS active, u.banned_until, u.last_sign_in_at,
         COALESCE(p.is_onboarded, FALSE) AS onboarded,
         COALESCE(p.full_name, u.raw_user_meta_data ->> 'full_name') AS full_name,
         p.first_name, p.last_name, p.designation, p.nationality, p.date_of_birth, p.gender,
         COALESCE(p.avatar_url, u.raw_user_meta_data ->> 'avatar_url') AS avatar_url,
         p.backup_email, p.backup_email_verified_at, p.backup_email_pending,
         u.updated_at, p.mobile,
         u.raw_user_meta_data ->> 'backup_mobile' AS backup_mobile,
         COALESCE(p.mobile IS NOT NULL AND u.raw_user_meta_data ->> 'mobile_verified' = p.mobile, FALSE) AS mobile_verified,
         u.raw_user_meta_data ->> 'primary_2fa_method' AS primary_2fa_method
    FROM auth.users u
    LEFT JOIN public.profiles p ON p.id = u.id
`;

export function toUserBean(row, extras = {}) {
  if (!row) return null;
  return {
    id: row.id,
    email: row.email,
    fullName: row.full_name || null,
    firstName: row.first_name || null,
    lastName: row.last_name || null,
    designation: row.designation || null,
    nationality: row.nationality || null,
    dateOfBirth: row.date_of_birth || null,
    gender: row.gender || null,
    avatarUrl: row.avatar_url || null,
    mobile: row.mobile || null,
    backupMobile: row.backup_mobile || null,
    mobileVerified: Boolean(row.mobile_verified),
    backupEmail: row.backup_email || null,
    backupEmailVerified: Boolean(row.backup_email_verified_at),
    backupEmailPending: row.backup_email_pending || null,
    authProvider: row.auth_provider || 'local',
    emailVerified: Boolean(row.email_verified_at),
    onboarded: Boolean(row.onboarded),
    primary2faMethod: row.primary_2fa_method || null,
    updatedAt: row.updated_at || null,
    lastSignInAt: row.last_sign_in_at || null,
    ...extras,
  };
}

export async function findUserByEmail(email) {
  const res = await query(`${SELECT_USER_SQL} WHERE lower(u.email) = lower($1) LIMIT 1`, [
    String(email || '').trim(),
  ]);
  return res.rows[0] || null;
}

export async function findUserById(userId) {
  const res = await query(`${SELECT_USER_SQL} WHERE u.id = $1 LIMIT 1`, [userId]);
  return res.rows[0] || null;
}

export async function findUserByBackupEmail(email) {
  const e = String(email || '').trim().toLowerCase();
  const res = await query(
    `${SELECT_USER_SQL} WHERE lower(p.backup_email) = $1 OR lower(p.backup_email_pending) = $1 LIMIT 1`,
    [e]
  );
  return res.rows[0] || null;
}

export async function getMfaStatus(userId) {
  const [totpRes, passkeyRes, mobileRes, recoveryRes, primaryRes] = await Promise.all([
    query(
      "SELECT COUNT(*)::int AS cnt FROM auth.mfa_factors WHERE user_id = $1 AND factor_type = 'totp' AND status = 'verified'",
      [userId]
    ),
    query('SELECT COUNT(*)::int AS cnt FROM public.user_passkeys WHERE user_id = $1', [userId]),
    query(
      "SELECT COALESCE(jsonb_array_length(raw_user_meta_data -> 'mobile_devices'), 0)::int AS cnt FROM auth.users WHERE id = $1",
      [userId]
    ),
    query(
      "SELECT COUNT(*)::int AS cnt FROM public.mfa_recovery_codes WHERE user_id = $1 AND factor_type = 'totp' AND used_at IS NULL",
      [userId]
    ),
    query("SELECT raw_user_meta_data ->> 'primary_2fa_method' AS method FROM auth.users WHERE id = $1", [
      userId,
    ]),
  ]);

  const totpCount = totpRes.rows[0]?.cnt || 0;
  const passkeyCount = passkeyRes.rows[0]?.cnt || 0;
  const mobileCount = mobileRes.rows[0]?.cnt || 0;
  const recoveryCodeCount = recoveryRes.rows[0]?.cnt || 0;
  const primaryMethod = primaryRes.rows[0]?.method || null;

  return {
    totpEnabled: totpCount > 0,
    passkeyEnabled: passkeyCount > 0,
    mobileEnabled: mobileCount > 0,
    totpCount,
    passkeyCount,
    mobileCount,
    recoveryCodeCount,
    primaryMethod,
    hasAnyMfa: totpCount > 0 || passkeyCount > 0 || mobileCount > 0,
  };
}

export async function openSessionAndIssueTokens(user, clientInfo, mfaVerified) {
  const sessionId = crypto.randomUUID();
  await query(
    `INSERT INTO public.user_sessions (id, user_id, browser, os, device_type, ip_address, user_agent)
     VALUES ($1, $2, $3, $4, $5, $6, $7)`,
    [
      sessionId,
      user.id,
      clientInfo?.browser || 'Unknown Browser',
      clientInfo?.os || 'Unknown OS',
      clientInfo?.deviceType || 'Desktop',
      clientInfo?.ip || '127.0.0.1',
      clientInfo?.userAgent || '',
    ]
  );

  const refreshToken = newRefreshToken();
  const refreshExpires = new Date(Date.now() + env.jwt.refreshTokenDays * 86400 * 1000);
  await query(
    `INSERT INTO auth.refresh_tokens (user_id, session_id, token_hash, expires_at, mfa_verified)
     VALUES ($1, $2, $3, $4, $5)`,
    [user.id, sessionId, hashToken(refreshToken), refreshExpires, Boolean(mfaVerified)]
  );

  await query('UPDATE auth.users SET last_sign_in_at = NOW() WHERE id = $1', [user.id]);

  const accessToken = await issueAccessToken({
    userId: user.id,
    email: user.email,
    sessionId,
    mfaVerified,
  });

  const company = await getActiveCompany(user.id);
  const mfa = await getMfaStatus(user.id);

  return {
    success: true,
    accessToken,
    refreshToken,
    expiresIn: accessTokenSeconds(),
    tokenType: 'Bearer',
    sessionId,
    mfaRequired: !mfaVerified,
    mfaVerified: Boolean(mfaVerified),
    mfaMethods: mfa,
    user: toUserBean(user, {
      companyId: company?.companyId || null,
      companyName: company?.companyName || null,
      companyLogoUrl: company?.logoUrl || null,
      companyRole: company?.role || null,
      isAdmin: Boolean(company?.isAdmin),
      mfaVerified: Boolean(mfaVerified),
    }),
  };
}

export async function createAndSendOtp({ userId, email, purpose = 'email' }) {
  const latestRes = await query(
    `SELECT * FROM auth.otp_challenges
      WHERE user_id = $1 AND purpose = $2 AND consumed_at IS NULL
      ORDER BY created_at DESC LIMIT 1`,
    [userId, purpose]
  );
  if (latestRes.rows.length > 0) {
    const elapsedSec = (Date.now() - new Date(latestRes.rows[0].last_sent_at).getTime()) / 1000;
    if (elapsedSec < env.auth.otpResendSeconds) {
      const wait = Math.ceil(env.auth.otpResendSeconds - elapsedSec);
      return { sent: false, waitSeconds: wait, message: `Please wait ${wait} seconds before requesting a new code.` };
    }
  }

  await query(
    'UPDATE auth.otp_challenges SET consumed_at = NOW() WHERE user_id = $1 AND purpose = $2 AND consumed_at IS NULL',
    [userId, purpose]
  );

  const code = generateOtpCode(6);
  const otpHash = hashToken(`${userId}:${purpose}:${code}`);
  const expiresAt = new Date(Date.now() + env.auth.otpMinutes * 60 * 1000);

  await query(
    `INSERT INTO auth.otp_challenges (user_id, purpose, email, otp_hash, expires_at, attempts, last_sent_at)
     VALUES ($1, $2, $3, $4, $5, 0, NOW())`,
    [userId, purpose, email, otpHash, expiresAt]
  );

  if (env.auth.devLogOtp) {
    console.log(`[OTP:DEV] purpose=${purpose} email=${email} code=${code}`);
  }

  await sendMail({
    to: email,
    subject:
      purpose === 'signup'
        ? 'Verify your Xentra People account'
        : purpose === 'recovery'
        ? 'Reset your Xentra People password'
        : 'Your Xentra People verification code',
    html: buildOtpEmailHtml({ code, purpose, expiresMinutes: env.auth.otpMinutes }),
    text: `Your Xentra People verification code is: ${code} (expires in ${env.auth.otpMinutes} minutes).`,
  });

  return {
    sent: true,
    expiresIn: env.auth.otpMinutes * 60,
    resendAfter: env.auth.otpResendSeconds,
  };
}

export async function verifyOtpChallenge({ userId, purpose = 'email', code }) {
  const res = await query(
    `SELECT * FROM auth.otp_challenges
      WHERE user_id = $1 AND purpose = $2 AND consumed_at IS NULL
      ORDER BY created_at DESC LIMIT 1`,
    [userId, purpose]
  );
  if (res.rows.length === 0) {
    return { ok: false, message: 'No active verification code found. Please request a new one.' };
  }
  const ch = res.rows[0];
  if (new Date(ch.expires_at).getTime() < Date.now()) {
    return { ok: false, message: 'This verification code has expired. Please request a new one.' };
  }
  if (ch.attempts >= env.auth.otpMaxAttempts) {
    return { ok: false, message: 'Too many invalid attempts. Please request a new code.' };
  }

  const candidateHash = hashToken(`${userId}:${purpose}:${String(code || '').trim()}`);
  const match =
    candidateHash.length === ch.otp_hash.length &&
    crypto.timingSafeEqual(Buffer.from(candidateHash), Buffer.from(ch.otp_hash));

  if (!match) {
    await query('UPDATE auth.otp_challenges SET attempts = attempts + 1 WHERE id = $1', [ch.id]);
    const remaining = Math.max(0, env.auth.otpMaxAttempts - (ch.attempts + 1));
    return {
      ok: false,
      message:
        remaining > 0
          ? `Invalid verification code. ${remaining} attempt(s) remaining.`
          : 'Too many invalid attempts. Please request a new code.',
    };
  }

  await query('UPDATE auth.otp_challenges SET consumed_at = NOW() WHERE id = $1', [ch.id]);
  return { ok: true, challenge: ch };
}

export async function verifyTotpCode(userId, code) {
  const clean = String(code || '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(clean)) return false;

  const res = await query(
    "SELECT secret FROM auth.mfa_factors WHERE user_id = $1 AND factor_type = 'totp' AND status = 'verified'",
    [userId]
  );
  authenticator.options = { window: 1 };
  for (const row of res.rows) {
    try {
      if (authenticator.check(clean, row.secret)) return true;
    } catch {
      // ignore malformed secret
    }
  }
  return false;
}

export async function verifyGoogleAccessToken(accessToken) {
  if (!accessToken) return null;
  try {
    // Support both ID tokens and OAuth access tokens
    if (String(accessToken).split('.').length === 3 && env.auth.googleClientId) {
      const ticket = await googleClient.verifyIdToken({
        idToken: accessToken,
        audience: env.auth.googleClientId,
      });
      const payload = ticket.getPayload();
      return payload
        ? {
            email: payload.email,
            name: payload.name,
            picture: payload.picture,
            emailVerified: Boolean(payload.email_verified),
            sub: payload.sub,
          }
        : null;
    }
    const resp = await fetch('https://www.googleapis.com/oauth2/v3/userinfo', {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    if (!resp.ok) return null;
    const data = await resp.json();
    return data?.email
      ? {
          email: data.email,
          name: data.name || data.email.split('@')[0],
          picture: data.picture || null,
          emailVerified: Boolean(data.email_verified),
          sub: data.sub,
        }
      : null;
  } catch (err) {
    console.error('[GOOGLE AUTH] verify failed:', err.message);
    return null;
  }
}

export async function promoteSessionMfa(userId, sessionId, email, eventLabel = '2fa_verified') {
  await query(
    'UPDATE auth.refresh_tokens SET mfa_verified = TRUE WHERE session_id = $1 AND user_id = $2',
    [sessionId, userId]
  );
  const accessToken = await issueAccessToken({
    userId,
    email,
    sessionId,
    mfaVerified: true,
  });
  const refreshToken = newRefreshToken();
  const refreshExpires = new Date(Date.now() + env.jwt.refreshTokenDays * 86400 * 1000);
  await query(
    `INSERT INTO auth.refresh_tokens (user_id, session_id, token_hash, expires_at, mfa_verified)
     VALUES ($1, $2, $3, $4, TRUE)`,
    [userId, sessionId, hashToken(refreshToken), refreshExpires]
  );
  const user = await findUserById(userId);
  const company = await getActiveCompany(userId);
  const mfa = await getMfaStatus(userId);
  await recordSecurityLog(userId, eventLabel, 'Second-factor authentication completed.');

  return {
    success: true,
    accessToken,
    refreshToken,
    expiresIn: accessTokenSeconds(),
    tokenType: 'Bearer',
    sessionId,
    mfaRequired: false,
    mfaVerified: true,
    mfaMethods: mfa,
    user: toUserBean(user, {
      companyId: company?.companyId || null,
      companyName: company?.companyName || null,
      companyLogoUrl: company?.logoUrl || null,
      companyRole: company?.role || null,
      isAdmin: Boolean(company?.isAdmin),
      mfaVerified: true,
    }),
  };
}

export async function verifyAndConsumeRecoveryCode(userId, recoveryKey) {
  const hash = hashRecoveryCode(recoveryKey);
  const res = await query(
    `UPDATE public.mfa_recovery_codes
        SET used_at = NOW()
      WHERE user_id = $1 AND factor_type = 'totp' AND used_at IS NULL AND code_hash = $2
      RETURNING id`,
    [userId, hash]
  );
  if (res.rows.length > 0) return true;
  // Also try legacy database function if hashes differ
  try {
    const legacy = await query("SELECT public.consume_mfa_recovery_code($1::uuid, $2, 'totp') AS ok", [
      userId,
      String(recoveryKey || '').trim(),
    ]);
    return Boolean(legacy.rows[0]?.ok);
  } catch {
    return false;
  }
}

export function hashPassword(plain) {
  return bcrypt.hash(String(plain), 10);
}

export function comparePassword(plain, hash) {
  if (!plain || !hash) return Promise.resolve(false);
  return bcrypt.compare(String(plain), String(hash));
}
