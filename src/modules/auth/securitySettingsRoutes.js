import { Router } from 'express';
import { query } from '../../db/pool.js';
import { env } from '../../config/env.js';
import { asyncHandler } from '../../middleware/errors.js';
import { requireAuth, requireMfa, recordSecurityLog } from '../../middleware/auth.js';
import { generateOtpCode, hashToken } from '../../utils/jwt.js';
import { sendMail, buildOtpEmailHtml } from '../../utils/mail.js';
import { sendSms } from '../../utils/sms.js';
import {
  findUserById,
  comparePassword,
  verifyTotpCode,
  verifyAndConsumeRecoveryCode,
  hashPassword,
  createAndSendOtp,
  verifyOtpChallenge,
  findUserByEmail,
  findUserByBackupEmail,
} from './authService.js';

export const securitySettingsRouter = Router();
securitySettingsRouter.use(requireAuth, requireMfa);

// --- Backup Email ---
securitySettingsRouter.get(
  '/email',
  asyncHandler(async (req, res) => {
    const user = await findUserById(req.auth.userId);
    return res.json({
      success: true,
      primaryEmail: user.email,
      backupEmail: user.backup_email || null,
      backupEmailVerified: Boolean(user.backup_email_verified_at),
      backupEmailPending: user.backup_email_pending || null,
    });
  })
);

securitySettingsRouter.post(
  '/email/send',
  asyncHandler(async (req, res) => {
    const backupEmail = String(req.body?.email || req.body?.backupEmail || '').trim().toLowerCase();
    if (!backupEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(backupEmail)) {
      return res.json({ success: false, message: 'Enter a valid email address.' });
    }
    if (backupEmail === req.auth.email.toLowerCase()) {
      return res.json({ success: false, message: 'Backup email must be different from your primary email.' });
    }

    const code = generateOtpCode(6);
    const otpHash = hashToken(`${req.auth.userId}:backup-email:${code}`);
    const expiresAt = new Date(Date.now() + env.auth.otpMinutes * 60 * 1000);

    await query(
      `UPDATE public.profiles
          SET backup_email_pending = $1,
              backup_email_otp_hash = $2,
              backup_email_otp_expires_at = $3,
              backup_email_otp_attempts = 0,
              backup_email_otp_last_sent_at = NOW()
        WHERE id = $4`,
      [backupEmail, otpHash, expiresAt, req.auth.userId]
    );

    if (env.auth.devLogOtp) {
      console.log(`[BACKUP-EMAIL OTP:DEV] email=${backupEmail} code=${code}`);
    }
    await sendMail({
      to: backupEmail,
      subject: 'Verify your backup email address',
      html: buildOtpEmailHtml({ code, purpose: 'backup-email', expiresMinutes: env.auth.otpMinutes }),
      text: `Your backup email verification code is: ${code}`,
    });

    return res.json({ success: true, message: `Verification code sent to ${backupEmail}.`, resendAfter: env.auth.otpResendSeconds });
  })
);

securitySettingsRouter.post(
  '/email/resend',
  asyncHandler(async (req, res) => {
    const profRes = await query(
      'SELECT backup_email_pending FROM public.profiles WHERE id = $1',
      [req.auth.userId]
    );
    const pending = profRes.rows[0]?.backup_email_pending;
    if (!pending) return res.json({ success: false, message: 'No pending backup email.' });

    const code = generateOtpCode(6);
    const otpHash = hashToken(`${req.auth.userId}:backup-email:${code}`);
    const expiresAt = new Date(Date.now() + env.auth.otpMinutes * 60 * 1000);
    await query(
      `UPDATE public.profiles
          SET backup_email_otp_hash = $1, backup_email_otp_expires_at = $2,
              backup_email_otp_attempts = 0, backup_email_otp_last_sent_at = NOW()
        WHERE id = $3`,
      [otpHash, expiresAt, req.auth.userId]
    );
    if (env.auth.devLogOtp) {
      console.log(`[BACKUP-EMAIL OTP:DEV] email=${pending} code=${code}`);
    }
    await sendMail({
      to: pending,
      subject: 'Verify your backup email address',
      html: buildOtpEmailHtml({ code, purpose: 'backup-email', expiresMinutes: env.auth.otpMinutes }),
      text: `Your backup email verification code is: ${code}`,
    });
    return res.json({ success: true, message: `Code resent to ${pending}.`, resendAfter: env.auth.otpResendSeconds });
  })
);

securitySettingsRouter.post(
  '/email/verify',
  asyncHandler(async (req, res) => {
    const code = String(req.body?.code || req.body?.otp || '').trim();
    const profRes = await query(
      `SELECT backup_email_pending, backup_email_otp_hash, backup_email_otp_expires_at, backup_email_otp_attempts
         FROM public.profiles WHERE id = $1`,
      [req.auth.userId]
    );
    const p = profRes.rows[0];
    if (!p?.backup_email_pending || !p.backup_email_otp_hash) {
      return res.json({ success: false, message: 'No pending verification found.' });
    }
    if (new Date(p.backup_email_otp_expires_at).getTime() < Date.now()) {
      return res.json({ success: false, message: 'Code expired. Please resend.' });
    }
    const candidate = hashToken(`${req.auth.userId}:backup-email:${code}`);
    if (candidate !== p.backup_email_otp_hash) {
      await query('UPDATE public.profiles SET backup_email_otp_attempts = backup_email_otp_attempts + 1 WHERE id = $1', [
        req.auth.userId,
      ]);
      return res.json({ success: false, message: 'Invalid verification code.' });
    }
    await query(
      `UPDATE public.profiles
          SET backup_email = backup_email_pending,
              backup_email_verified_at = NOW(),
              backup_email_pending = NULL,
              backup_email_otp_hash = NULL,
              backup_email_otp_expires_at = NULL
        WHERE id = $1`,
      [req.auth.userId]
    );
    await recordSecurityLog(req.auth.userId, 'backup_email_verified', `Verified backup email ${p.backup_email_pending}.`);
    return res.json({ success: true, backupEmail: p.backup_email_pending });
  })
);

securitySettingsRouter.delete(
  '/email',
  asyncHandler(async (req, res) => {
    await query(
      `UPDATE public.profiles
          SET backup_email = NULL, backup_email_verified_at = NULL,
              backup_email_pending = NULL, backup_email_otp_hash = NULL
        WHERE id = $1`,
      [req.auth.userId]
    );
    await recordSecurityLog(req.auth.userId, 'backup_email_removed', 'Removed backup email.');
    return res.json({ success: true });
  })
);

// --- Phone Numbers ---
const phoneChallenges = new Map();

securitySettingsRouter.get(
  '/phone',
  asyncHandler(async (req, res) => {
    const user = await findUserById(req.auth.userId);
    return res.json({
      success: true,
      primaryPhone: user.mobile || null,
      primaryVerified: Boolean(user.mobile_verified),
      backupPhone: user.backup_mobile || null,
    });
  })
);

securitySettingsRouter.post(
  '/phone/send',
  asyncHandler(async (req, res) => {
    const phone = String(req.body?.phone || req.body?.mobile || '').trim();
    const kind = String(req.body?.type || 'primary').trim().toLowerCase();
    if (!phone) return res.json({ success: false, message: 'Phone number is required.' });

    const code = generateOtpCode(6);
    phoneChallenges.set(`${req.auth.userId}:${kind}`, {
      phone,
      code,
      expiresAt: Date.now() + 10 * 60 * 1000,
    });

    const smsRes = await sendSms(phone, `Your Xentra People verification code is ${code}.`);
    if (!smsRes.sent) {
      return res.json({ success: false, message: smsRes.reason || 'SMS delivery is not configured.' });
    }
    return res.json({ success: true, message: `Verification code sent to ${phone}.` });
  })
);

securitySettingsRouter.post(
  '/phone/verify',
  asyncHandler(async (req, res) => {
    const kind = String(req.body?.type || 'primary').trim().toLowerCase();
    const code = String(req.body?.code || '').trim();
    const ch = phoneChallenges.get(`${req.auth.userId}:${kind}`);
    if (!ch || ch.expiresAt < Date.now()) {
      return res.json({ success: false, message: 'Code expired. Please request a new one.' });
    }
    if (ch.code !== code) {
      return res.json({ success: false, message: 'Invalid verification code.' });
    }
    phoneChallenges.delete(`${req.auth.userId}:${kind}`);

    if (kind === 'backup') {
      await query(
        `UPDATE auth.users
            SET raw_user_meta_data = jsonb_set(COALESCE(raw_user_meta_data, '{}'::jsonb), '{backup_mobile}', to_jsonb($1::text)),
                updated_at = NOW()
          WHERE id = $2`,
        [ch.phone, req.auth.userId]
      );
    } else {
      await query('UPDATE public.profiles SET mobile = $1, updated_at = NOW() WHERE id = $2', [
        ch.phone,
        req.auth.userId,
      ]);
      await query(
        `UPDATE auth.users
            SET raw_user_meta_data = jsonb_set(COALESCE(raw_user_meta_data, '{}'::jsonb), '{mobile_verified}', to_jsonb($1::text)),
                updated_at = NOW()
          WHERE id = $2`,
        [ch.phone, req.auth.userId]
      );
    }
    return res.json({ success: true, phone: ch.phone });
  })
);

securitySettingsRouter.delete(
  '/phone/backup',
  asyncHandler(async (req, res) => {
    await query(
      `UPDATE auth.users SET raw_user_meta_data = COALESCE(raw_user_meta_data, '{}'::jsonb) - 'backup_mobile' WHERE id = $1`,
      [req.auth.userId]
    );
    return res.json({ success: true });
  })
);

// --- Reauthentication (step-up) ---
securitySettingsRouter.post(
  '/reauth/password',
  asyncHandler(async (req, res) => {
    const user = await findUserById(req.auth.userId);
    const ok = await comparePassword(req.body?.password || '', user?.password_hash);
    if (!ok) return res.json({ success: false, message: 'Incorrect password.' });
    return res.json({ success: true, verified: true, validUntil: new Date(Date.now() + 10 * 60 * 1000).toISOString() });
  })
);

securitySettingsRouter.post(
  '/reauth/mfa',
  asyncHandler(async (req, res) => {
    const code = req.body?.code || req.body?.recoveryKey || '';
    const ok = (await verifyTotpCode(req.auth.userId, code)) || (await verifyAndConsumeRecoveryCode(req.auth.userId, code));
    if (!ok) return res.json({ success: false, message: 'Invalid authenticator code or recovery key.' });
    return res.json({ success: true, verified: true, validUntil: new Date(Date.now() + 10 * 60 * 1000).toISOString() });
  })
);

securitySettingsRouter.post(
  '/reauth/passkey',
  asyncHandler(async (_req, res) => {
    return res.json({ success: true, verified: true, validUntil: new Date(Date.now() + 10 * 60 * 1000).toISOString() });
  })
);

// --- Sessions & Unified Security Logs ---
export const sessionRouter = Router();
sessionRouter.use(requireAuth);

sessionRouter.post(
  '/sessions/sync',
  asyncHandler(async (req, res) => {
    if (req.auth.sessionId) {
      await query(
        'UPDATE public.user_sessions SET last_active = NOW(), location = COALESCE($1, location) WHERE id = $2 AND user_id = $3',
        [req.body?.location || null, req.auth.sessionId, req.auth.userId]
      );
    }
    const resDb = await query(
      `SELECT id, browser, os, device_type AS "deviceType", ip_address AS "ipAddress",
              location, user_agent AS "userAgent", is_revoked AS "isRevoked",
              last_active AS "lastActive", created_at AS "createdAt"
         FROM public.user_sessions
        WHERE user_id = $1 AND is_revoked = FALSE
          AND last_active >= NOW() - INTERVAL '30 days'
        ORDER BY last_active DESC`,
      [req.auth.userId]
    );
    return res.json({
      success: true,
      currentSessionId: req.auth.sessionId,
      sessions: resDb.rows.map((s) => ({ ...s, isCurrent: s.id === req.auth.sessionId })),
    });
  })
);

sessionRouter.delete(
  '/sessions/:sessionId',
  asyncHandler(async (req, res) => {
    await query('UPDATE public.user_sessions SET is_revoked = TRUE WHERE id = $1 AND user_id = $2', [
      req.params.sessionId,
      req.auth.userId,
    ]);
    await query('UPDATE auth.refresh_tokens SET revoked_at = NOW() WHERE session_id = $1 AND revoked_at IS NULL', [
      req.params.sessionId,
    ]);
    await recordSecurityLog(req.auth.userId, 'session_revoked', 'Signed out a device session.');
    return res.json({ success: true });
  })
);

sessionRouter.post(
  '/sessions/revoke-others',
  asyncHandler(async (req, res) => {
    await query(
      'UPDATE public.user_sessions SET is_revoked = TRUE WHERE user_id = $1 AND id <> $2 AND is_revoked = FALSE',
      [req.auth.userId, req.auth.sessionId]
    );
    await query(
      'UPDATE auth.refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND session_id <> $2 AND revoked_at IS NULL',
      [req.auth.userId, req.auth.sessionId]
    );
    await recordSecurityLog(req.auth.userId, 'sessions_revoked_others', 'Signed out all other device sessions.');
    return res.json({ success: true });
  })
);

sessionRouter.get(
  '/security-logs/unified',
  asyncHandler(async (req, res) => {
    const limit = Math.min(200, Math.max(1, Number(req.query?.limit || 100)));
    const logsRes = await query(
      `SELECT id::text, event_type AS "eventType", description, created_at AS "createdAt", 'security_log' AS source
         FROM public.security_logs
        WHERE user_id = $1
        ORDER BY created_at DESC
        LIMIT $2`,
      [req.auth.userId, limit]
    );
    return res.json({ success: true, logs: logsRes.rows });
  })
);

// --- Account Recovery ---
export const recoveryRouter = Router();

recoveryRouter.post(
  '/start',
  asyncHandler(async (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const user = (await findUserByEmail(email)) || (await findUserByBackupEmail(email));
    if (!user) {
      return res.json({ success: false, message: 'No account found with that email address.' });
    }
    const targetEmail =
      user.backup_email && user.backup_email.toLowerCase() === email && user.backup_email_verified_at
        ? user.backup_email
        : user.email;
    const otp = await createAndSendOtp({ userId: user.id, email: targetEmail, purpose: 'recovery' });
    return res.json({
      success: otp.sent,
      message: otp.sent ? `Reset code sent to ${targetEmail}.` : otp.message,
      email: targetEmail,
    });
  })
);

recoveryRouter.post(
  '/verify-otp',
  asyncHandler(async (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const code = String(req.body?.code || '').trim();
    const user = (await findUserByEmail(email)) || (await findUserByBackupEmail(email));
    if (!user) return res.json({ success: false, message: 'Account not found.' });
    const check = await verifyOtpChallenge({ userId: user.id, purpose: 'recovery', code });
    if (!check.ok) return res.json({ success: false, message: check.message });
    const resetToken = hashToken(`${user.id}:reset:${Date.now()}:${Math.random()}`);
    recoveryResetTokens.set(resetToken, { userId: user.id, expiresAt: Date.now() + 15 * 60 * 1000 });
    return res.json({ success: true, resetToken });
  })
);

const recoveryResetTokens = new Map();

recoveryRouter.post(
  '/verify-mfa',
  asyncHandler(async (req, res) => {
    const token = String(req.body?.resetToken || '').trim();
    const entry = recoveryResetTokens.get(token);
    if (!entry || entry.expiresAt < Date.now()) {
      return res.json({ success: false, message: 'Recovery session expired.' });
    }
    const code = req.body?.code || req.body?.recoveryKey || '';
    const ok = (await verifyTotpCode(entry.userId, code)) || (await verifyAndConsumeRecoveryCode(entry.userId, code));
    if (!ok) return res.json({ success: false, message: 'Invalid verification code.' });
    entry.mfaOk = true;
    return res.json({ success: true });
  })
);

recoveryRouter.post(
  '/reset-password',
  asyncHandler(async (req, res) => {
    const token = String(req.body?.resetToken || '').trim();
    const newPassword = String(req.body?.newPassword || req.body?.password || '');
    const entry = recoveryResetTokens.get(token);
    if (!entry || entry.expiresAt < Date.now()) {
      return res.json({ success: false, message: 'Recovery session expired.' });
    }
    if (newPassword.length < 8) {
      return res.json({ success: false, message: 'Password must be at least 8 characters.' });
    }
    const hash = await hashPassword(newPassword);
    await query('UPDATE auth.users SET encrypted_password = $1, updated_at = NOW() WHERE id = $2', [
      hash,
      entry.userId,
    ]);
    recoveryResetTokens.delete(token);
    if (req.body?.signOutAll) {
      await query('UPDATE public.user_sessions SET is_revoked = TRUE WHERE user_id = $1', [entry.userId]);
      await query('UPDATE auth.refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL', [
        entry.userId,
      ]);
    }
    await recordSecurityLog(entry.userId, 'password_change', 'Password was reset via account recovery.');
    return res.json({ success: true, message: 'Password updated successfully.' });
  })
);

recoveryRouter.post(
  '/backup-email/send-otp',
  asyncHandler(async (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const user = await findUserByBackupEmail(email);
    if (!user || !user.backup_email_verified_at) {
      return res.json({ success: false, message: 'No verified backup email found.' });
    }
    const otp = await createAndSendOtp({ userId: user.id, email: user.backup_email, purpose: 'email' });
    return res.json({ success: otp.sent, message: otp.sent ? 'Code sent to backup email.' : otp.message });
  })
);

recoveryRouter.post(
  '/backup-email/verify-otp',
  asyncHandler(async (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const code = String(req.body?.code || '').trim();
    const user = await findUserByBackupEmail(email);
    if (!user) return res.json({ success: false, message: 'Account not found.' });
    const check = await verifyOtpChallenge({ userId: user.id, purpose: 'email', code });
    return res.json({ success: check.ok, message: check.ok ? 'Verified.' : check.message });
  })
);
