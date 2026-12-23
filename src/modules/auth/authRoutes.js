import { Router } from 'express';
import crypto from 'node:crypto';
import { query } from '../../db/pool.js';
import { env } from '../../config/env.js';
import { asyncHandler } from '../../middleware/errors.js';
import { requireAuth, getActiveCompany, recordSecurityLog } from '../../middleware/auth.js';
import { getClientInfo } from '../../utils/userAgent.js';
import {
  getJwks,
  issueAccessToken,
  accessTokenSeconds,
  newRefreshToken,
  hashToken,
} from '../../utils/jwt.js';
import {
  findUserByEmail,
  findUserById,
  findUserByBackupEmail,
  getMfaStatus,
  openSessionAndIssueTokens,
  createAndSendOtp,
  verifyOtpChallenge,
  verifyTotpCode,
  verifyGoogleAccessToken,
  promoteSessionMfa,
  verifyAndConsumeRecoveryCode,
  hashPassword,
  comparePassword,
  toUserBean,
} from './authService.js';

export const jwksRouter = Router();
jwksRouter.get(
  '/.well-known/jwks.json',
  asyncHandler(async (_req, res) => {
    const jwks = await getJwks();
    res.json(jwks);
  })
);

export const authPublicRouter = Router();

authPublicRouter.post(
  '/signup',
  asyncHandler(async (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    const fullName = String(req.body?.fullName || '').trim();

    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.json({ success: false, message: 'Please enter a valid email address.' });
    }
    if (password.length < 8) {
      return res.json({ success: false, message: 'Password must be at least 8 characters long.' });
    }

    const existing = await findUserByEmail(email);
    if (existing) {
      if (existing.email_verified_at) {
        return res.json({ success: false, message: 'An account with this email already exists.' });
      }
      // Allow re-registering an unverified account cleanly
      await query('DELETE FROM auth.users WHERE id = $1 AND email_confirmed_at IS NULL', [existing.id]);
    }

    const userId = crypto.randomUUID();
    const passwordHash = await hashPassword(password);
    const appMeta = JSON.stringify({ provider: 'email', providers: ['email'] });
    const userMeta = JSON.stringify({ full_name: fullName || email.split('@')[0] });

    await query(
      `INSERT INTO auth.users (id, aud, role, email, encrypted_password, raw_app_meta_data, raw_user_meta_data)
       VALUES ($1, 'authenticated', 'authenticated', $2, $3, $4::jsonb, $5::jsonb)`,
      [userId, email, passwordHash, appMeta, userMeta]
    );

    // Ensure profile row exists even if DB trigger was skipped
    await query(
      `INSERT INTO public.profiles (id, full_name, is_onboarded)
       VALUES ($1, $2, FALSE)
       ON CONFLICT (id) DO NOTHING`,
      [userId, fullName || email.split('@')[0]]
    );

    const otp = await createAndSendOtp({ userId, email, purpose: 'signup' });
    return res.json({
      success: true,
      message: otp.sent
        ? 'Account created! Please verify the 6-digit code sent to your email.'
        : otp.message,
      email,
      requiresOtp: true,
      resendAfter: otp.resendAfter || env.auth.otpResendSeconds,
    });
  })
);

authPublicRouter.post(
  '/login',
  asyncHandler(async (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');

    if (!email || !password) {
      return res.json({ success: false, message: 'Email and password are required.' });
    }

    const user = await findUserByEmail(email);
    if (!user || !user.active) {
      return res.json({ success: false, message: 'Invalid email or password.' });
    }
    if (user.banned_until && new Date(user.banned_until).getTime() > Date.now()) {
      return res.json({ success: false, message: 'This account is temporarily suspended.' });
    }
    const valid = await comparePassword(password, user.password_hash);
    if (!valid) {
      return res.json({ success: false, message: 'Invalid email or password.' });
    }
    if (!user.email_verified_at) {
      await createAndSendOtp({ userId: user.id, email: user.email, purpose: 'signup' });
      return res.json({
        success: false,
        requiresVerification: true,
        email: user.email,
        message: 'Please verify your email address first. A new code has been sent.',
      });
    }

    const mfa = await getMfaStatus(user.id);
    const mfaCleared = !mfa.hasAnyMfa;
    const result = await openSessionAndIssueTokens(user, getClientInfo(req), mfaCleared);
    await recordSecurityLog(user.id, 'login_success', 'Signed in with email and password.');
    return res.json(result);
  })
);

authPublicRouter.get(
  '/login/companies',
  asyncHandler(async (_req, res) => {
    const result = await query(
      `SELECT id, name, legal_name, logo_url FROM public.companies ORDER BY name ASC`
    );
    return res.json({
      success: true,
      companies: result.rows.map((r) => ({
        id: r.id,
        name: r.name,
        legalName: r.legal_name,
        logoUrl: r.logo_url,
      })),
    });
  })
);

authPublicRouter.post(
  '/employee-login',
  asyncHandler(async (req, res) => {
    const companyId = String(req.body?.companyId || '').trim();
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');

    if (!companyId || !email || !password) {
      return res.json({ success: false, message: 'Company, email, and password are required.' });
    }

    const linkRes = await query(
      `SELECT el.*, er.name AS employee_name
         FROM public.employee_logins el
         LEFT JOIN public.employee_roster er ON er.company_id = el.company_id AND er.id = el.employee_id
         JOIN auth.users u ON u.id = el.user_id
        WHERE el.company_id = $1 AND lower(u.email) = $2
        LIMIT 1`,
      [companyId, email]
    );
    if (linkRes.rows.length === 0) {
      return res.json({ success: false, message: 'No employee account found for this company and email.' });
    }
    const link = linkRes.rows[0];
    if (link.blocked) {
      return res.json({ success: false, message: 'This employee login is blocked. Contact your administrator.' });
    }

    const user = await findUserById(link.user_id);
    if (!user || !(await comparePassword(password, user.password_hash))) {
      return res.json({ success: false, message: 'Invalid email or password.' });
    }

    const mfa = await getMfaStatus(user.id);
    const result = await openSessionAndIssueTokens(user, getClientInfo(req), !mfa.hasAnyMfa);
    await recordSecurityLog(user.id, 'login_success', `Employee login (${link.employee_id}).`);
    return res.json(result);
  })
);

authPublicRouter.get('/oauth/google/config', (_req, res) => {
  res.json({
    enabled: Boolean(env.auth.googleClientId),
    clientId: env.auth.googleClientId,
  });
});

authPublicRouter.post(
  '/oauth/google',
  asyncHandler(async (req, res) => {
    const accessToken = req.body?.accessToken || req.body?.idToken || '';
    const profile = await verifyGoogleAccessToken(accessToken);
    if (!profile?.email) {
      return res.json({ success: false, message: 'Google sign-in verification failed.' });
    }

    const email = profile.email.toLowerCase();
    let user = await findUserByEmail(email);

    if (!user) {
      const userId = crypto.randomUUID();
      const appMeta = JSON.stringify({ provider: 'google', providers: ['google'] });
      const userMeta = JSON.stringify({ full_name: profile.name, avatar_url: profile.picture });
      await query(
        `INSERT INTO auth.users (id, aud, role, email, encrypted_password, email_confirmed_at, raw_app_meta_data, raw_user_meta_data)
         VALUES ($1, 'authenticated', 'authenticated', $2, '', NOW(), $3::jsonb, $4::jsonb)`,
        [userId, email, appMeta, userMeta]
      );
      await query(
        `INSERT INTO public.profiles (id, full_name, avatar_url, is_onboarded)
         VALUES ($1, $2, $3, FALSE)
         ON CONFLICT (id) DO NOTHING`,
        [userId, profile.name, profile.picture]
      );
      user = await findUserById(userId);
    }

    const mfa = await getMfaStatus(user.id);
    const result = await openSessionAndIssueTokens(user, getClientInfo(req), !mfa.hasAnyMfa);
    await recordSecurityLog(user.id, 'login_success', 'Signed in with Google.');
    return res.json(result);
  })
);

authPublicRouter.post(
  '/otp/send',
  asyncHandler(async (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const purpose = String(req.body?.purpose || req.body?.type || 'email').trim().toLowerCase();

    if (!email) {
      return res.json({ success: false, message: 'Email is required.' });
    }

    let user = await findUserByEmail(email);
    let targetEmail = email;
    if (!user) {
      user = await findUserByBackupEmail(email);
      if (user && user.backup_email && user.backup_email.toLowerCase() === email && user.backup_email_verified_at) {
        targetEmail = user.backup_email;
      } else {
        user = null;
      }
    }

    if (!user) {
      return res.json({ success: false, message: 'No account found for this email address.' });
    }

    const otp = await createAndSendOtp({
      userId: user.id,
      email: targetEmail,
      purpose: purpose === 'signup' ? 'signup' : 'email',
    });

    if (!otp.sent) {
      return res.json({ success: false, message: otp.message, waitSeconds: otp.waitSeconds });
    }
    return res.json({
      success: true,
      message: `A 6-digit verification code has been sent to ${targetEmail}.`,
      expiresIn: otp.expiresIn,
      resendAfter: otp.resendAfter,
    });
  })
);

authPublicRouter.post(
  '/otp/verify',
  asyncHandler(async (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const code = String(req.body?.code || req.body?.otp || '').trim();
    const purpose = String(req.body?.purpose || req.body?.type || 'email').trim().toLowerCase();

    if (!email || !code) {
      return res.json({ success: false, message: 'Email and verification code are required.' });
    }

    let user = await findUserByEmail(email);
    if (!user) {
      user = await findUserByBackupEmail(email);
    }
    if (!user) {
      return res.json({ success: false, message: 'Account not found.' });
    }

    const normalizedPurpose = purpose === 'signup' ? 'signup' : 'email';
    const check = await verifyOtpChallenge({ userId: user.id, purpose: normalizedPurpose, code });
    if (!check.ok) {
      return res.json({ success: false, message: check.message });
    }

    if (normalizedPurpose === 'signup') {
      await query(
        'UPDATE auth.users SET email_confirmed_at = COALESCE(email_confirmed_at, NOW()), updated_at = NOW() WHERE id = $1',
        [user.id]
      );
    }

    const refreshedUser = await findUserById(user.id);
    const mfa = await getMfaStatus(user.id);
    const result = await openSessionAndIssueTokens(refreshedUser, getClientInfo(req), !mfa.hasAnyMfa);
    await recordSecurityLog(user.id, 'login_success', `Verified ${normalizedPurpose} OTP code.`);
    return res.json(result);
  })
);

authPublicRouter.post(
  '/refresh-token',
  asyncHandler(async (req, res) => {
    const raw = String(req.body?.refreshToken || '').trim();
    if (!raw) {
      return res.status(401).json({ success: false, message: 'Refresh token is required.' });
    }

    const tokenRes = await query(
      `SELECT id, user_id, session_id, expires_at, revoked_at, mfa_verified
         FROM auth.refresh_tokens
        WHERE token_hash = $1 LIMIT 1`,
      [hashToken(raw)]
    );
    if (tokenRes.rows.length === 0) {
      return res.status(401).json({ success: false, message: 'Invalid refresh token.' });
    }

    const rt = tokenRes.rows[0];
    if (rt.revoked_at || new Date(rt.expires_at).getTime() < Date.now()) {
      return res.status(401).json({ success: false, message: 'Refresh token expired or revoked.' });
    }

    const sessRes = await query(
      'SELECT COUNT(*)::int AS cnt FROM public.user_sessions WHERE id = $1 AND user_id = $2 AND is_revoked = FALSE',
      [rt.session_id, rt.user_id]
    );
    if ((sessRes.rows[0]?.cnt || 0) === 0) {
      return res.status(401).json({ success: false, message: 'Session has been revoked.' });
    }

    // Rotate refresh token
    await query('UPDATE auth.refresh_tokens SET revoked_at = NOW() WHERE id = $1', [rt.id]);
    await query('UPDATE public.user_sessions SET last_active = NOW() WHERE id = $1', [rt.session_id]);

    const user = await findUserById(rt.user_id);
    if (!user || !user.active) {
      return res.status(401).json({ success: false, message: 'Account not found or inactive.' });
    }

    const nextRefresh = newRefreshToken();
    const expiresAt = new Date(Date.now() + env.jwt.refreshTokenDays * 86400 * 1000);
    await query(
      `INSERT INTO auth.refresh_tokens (user_id, session_id, token_hash, expires_at, mfa_verified)
       VALUES ($1, $2, $3, $4, $5)`,
      [rt.user_id, rt.session_id, hashToken(nextRefresh), expiresAt, Boolean(rt.mfa_verified)]
    );

    const accessToken = await issueAccessToken({
      userId: user.id,
      email: user.email,
      sessionId: rt.session_id,
      mfaVerified: Boolean(rt.mfa_verified),
    });

    const company = await getActiveCompany(user.id);
    return res.json({
      success: true,
      accessToken,
      refreshToken: nextRefresh,
      expiresIn: accessTokenSeconds(),
      tokenType: 'Bearer',
      sessionId: rt.session_id,
      mfaVerified: Boolean(rt.mfa_verified),
      user: toUserBean(user, {
        companyId: company?.companyId || null,
        companyName: company?.companyName || null,
        companyLogoUrl: company?.logoUrl || null,
        companyRole: company?.role || null,
        isAdmin: Boolean(company?.isAdmin),
        mfaVerified: Boolean(rt.mfa_verified),
      }),
    });
  })
);

authPublicRouter.get(
  '/mfa-methods',
  asyncHandler(async (req, res) => {
    const email = String(req.query?.email || '').trim().toLowerCase();
    if (!email) {
      return res.json({
        success: false,
        totp: false,
        passkey: false,
        mobile: false,
        hasBackupEmail: false,
        primaryMethod: null,
      });
    }
    const user = (await findUserByEmail(email)) || (await findUserByBackupEmail(email));
    if (!user) {
      return res.json({
        success: true,
        exists: false,
        totp: false,
        passkey: false,
        mobile: false,
        hasBackupEmail: false,
        primaryMethod: null,
      });
    }
    const mfa = await getMfaStatus(user.id);
    return res.json({
      success: true,
      exists: true,
      totp: mfa.totpEnabled,
      passkey: mfa.passkeyEnabled,
      mobile: mfa.mobileEnabled,
      hasBackupEmail: Boolean(user.backup_email && user.backup_email_verified_at),
      primaryMethod: mfa.primaryMethod,
      methods: mfa,
    });
  })
);

export const authResourceRouter = Router();
authResourceRouter.use(requireAuth);

authResourceRouter.get(
  '/getLoggedInUserDetail',
  asyncHandler(async (req, res) => {
    const user = await findUserById(req.auth.userId);
    if (!user) {
      return res.status(401).json({ success: false, message: 'User not found.' });
    }
    const sessRes = await query(
      'SELECT COUNT(*)::int AS cnt FROM public.user_sessions WHERE id = $1 AND user_id = $2 AND is_revoked = FALSE',
      [req.auth.sessionId, req.auth.userId]
    );
    if ((sessRes.rows[0]?.cnt || 0) === 0) {
      return res.status(401).json({ success: false, message: 'Session has been revoked.' });
    }

    const company = await getActiveCompany(user.id);
    const mfa = await getMfaStatus(user.id);

    return res.json({
      success: true,
      sessionId: req.auth.sessionId,
      mfaVerified: req.auth.mfaVerified,
      mfaMethods: mfa,
      user: toUserBean(user, {
        companyId: company?.companyId || null,
        companyName: company?.companyName || null,
        companyLogoUrl: company?.logoUrl || null,
        companyRole: company?.role || null,
        isAdmin: Boolean(company?.isAdmin),
        mfaVerified: req.auth.mfaVerified,
      }),
    });
  })
);

authResourceRouter.post(
  '/mfa/totp/verify',
  asyncHandler(async (req, res) => {
    const code = req.body?.code || '';
    const ok = await verifyTotpCode(req.auth.userId, code);
    if (!ok) {
      return res.json({ success: false, message: 'Invalid authenticator code.' });
    }
    const result = await promoteSessionMfa(req.auth.userId, req.auth.sessionId, req.auth.email, 'totp_verified');
    return res.json(result);
  })
);

authResourceRouter.post(
  '/mfa/recovery-key/verify',
  asyncHandler(async (req, res) => {
    const key = req.body?.recoveryKey || req.body?.code || '';
    const ok = await verifyAndConsumeRecoveryCode(req.auth.userId, key);
    if (!ok) {
      return res.json({ success: false, message: 'Invalid or already used recovery key.' });
    }
    const result = await promoteSessionMfa(req.auth.userId, req.auth.sessionId, req.auth.email, 'recovery_code_used');
    return res.json(result);
  })
);

authResourceRouter.get(
  '/mfa/primary-method',
  asyncHandler(async (req, res) => {
    const resDb = await query(
      "SELECT raw_user_meta_data ->> 'primary_2fa_method' AS method FROM auth.users WHERE id = $1",
      [req.auth.userId]
    );
    return res.json({ success: true, primaryMethod: resDb.rows[0]?.method || null });
  })
);

authResourceRouter.put(
  '/mfa/primary-method',
  asyncHandler(async (req, res) => {
    if (!req.auth.mfaVerified) {
      return res.json({ success: false, message: 'Complete the second-factor check first.' });
    }
    const method = String(req.body?.method || '').trim().toLowerCase();
    if (!['totp', 'passkey', 'mobile', 'email', 'none', ''].includes(method)) {
      return res.json({ success: false, message: 'Unsupported 2FA method.' });
    }
    await query(
      `UPDATE auth.users
          SET raw_user_meta_data = jsonb_set(COALESCE(raw_user_meta_data, '{}'::jsonb), '{primary_2fa_method}', to_jsonb($1::text)),
              updated_at = NOW()
        WHERE id = $2`,
      [method, req.auth.userId]
    );
    return res.json({ success: true, primaryMethod: method });
  })
);

authResourceRouter.get(
  '/security-logs',
  asyncHandler(async (req, res) => {
    if (!req.auth.mfaVerified) {
      return res.json({ success: false, message: 'Complete the second-factor check first.', logs: [] });
    }
    const eventType = req.query?.eventType ? String(req.query.eventType).trim() : null;
    const limit = Math.min(200, Math.max(1, Number(req.query?.limit || 50)));
    const result = await query(
      `SELECT id, created_at AS "createdAt", event_type AS "eventType", description
         FROM public.security_logs
        WHERE user_id = $1 AND ($2::text IS NULL OR event_type = $2)
        ORDER BY created_at DESC
        LIMIT $3`,
      [req.auth.userId, eventType, limit]
    );
    return res.json({ success: true, logs: result.rows });
  })
);

authResourceRouter.post(
  '/logout',
  asyncHandler(async (req, res) => {
    if (req.auth.sessionId) {
      await query('UPDATE public.user_sessions SET is_revoked = TRUE WHERE id = $1 AND user_id = $2', [
        req.auth.sessionId,
        req.auth.userId,
      ]);
      await query(
        'UPDATE auth.refresh_tokens SET revoked_at = NOW() WHERE session_id = $1 AND revoked_at IS NULL',
        [req.auth.sessionId]
      );
    }
    return res.json({ success: true });
  })
);
