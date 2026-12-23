import { Router } from 'express';
import { authenticator } from 'otplib';
import QRCode from 'qrcode';
import { query } from '../../db/pool.js';
import { asyncHandler } from '../../middleware/errors.js';
import { requireAuth, requireMfa, recordSecurityLog } from '../../middleware/auth.js';
import { generateRecoveryCodes, hashRecoveryCode } from '../../utils/jwt.js';

export const totpRouter = Router();
totpRouter.use(requireAuth, requireMfa);

// Store pending secrets in memory briefly during enrollment (or unverified mfa_factors row)
totpRouter.get(
  '/factors',
  asyncHandler(async (req, res) => {
    const [factorsRes, recoveryRes] = await Promise.all([
      query(
        `SELECT id, friendly_name AS "friendlyName", status, created_at AS "createdAt", updated_at AS "updatedAt"
           FROM auth.mfa_factors
          WHERE user_id = $1 AND factor_type = 'totp' AND status = 'verified'
          ORDER BY created_at DESC`,
        [req.auth.userId]
      ),
      query(
        `SELECT COUNT(*)::int AS cnt FROM public.mfa_recovery_codes
          WHERE user_id = $1 AND factor_type = 'totp' AND used_at IS NULL`,
        [req.auth.userId]
      ),
    ]);
    return res.json({
      success: true,
      factors: factorsRes.rows,
      remainingRecoveryCodes: recoveryRes.rows[0]?.cnt || 0,
    });
  })
);

totpRouter.post(
  '/enroll',
  asyncHandler(async (req, res) => {
    const friendlyName = String(req.body?.friendlyName || req.body?.name || 'Authenticator App').trim().slice(0, 60);
    const secret = authenticator.generateSecret();
    const otpauthUrl = authenticator.keyuri(req.auth.email, 'Xentra People', secret);
    const qrCodeDataUrl = await QRCode.toDataURL(otpauthUrl, { margin: 1, width: 220 });

    // Remove previous unverified drafts
    await query(
      "DELETE FROM auth.mfa_factors WHERE user_id = $1 AND factor_type = 'totp' AND status = 'unverified'",
      [req.auth.userId]
    );

    const ins = await query(
      `INSERT INTO auth.mfa_factors (id, user_id, friendly_name, factor_type, status, secret, created_at, updated_at)
       VALUES (gen_random_uuid(), $1, $2, 'totp', 'unverified', $3, NOW(), NOW())
       RETURNING id, friendly_name AS "friendlyName"`,
      [req.auth.userId, friendlyName, secret]
    );

    return res.json({
      success: true,
      factorId: ins.rows[0].id,
      friendlyName: ins.rows[0].friendlyName,
      secret,
      otpauthUrl,
      qrCode: qrCodeDataUrl,
    });
  })
);

totpRouter.post(
  '/enroll/verify',
  asyncHandler(async (req, res) => {
    const factorId = String(req.body?.factorId || '').trim();
    const code = String(req.body?.code || '').replace(/\s+/g, '');

    const resDb = await query(
      `SELECT id, secret, friendly_name FROM auth.mfa_factors
        WHERE id = $1 AND user_id = $2 AND factor_type = 'totp' LIMIT 1`,
      [factorId, req.auth.userId]
    );
    if (resDb.rows.length === 0) {
      return res.json({ success: false, message: 'Enrollment session not found.' });
    }
    const factor = resDb.rows[0];
    authenticator.options = { window: 1 };
    if (!authenticator.check(code, factor.secret)) {
      return res.json({ success: false, message: 'Invalid 6-digit code. Please check your authenticator app.' });
    }

    await query("UPDATE auth.mfa_factors SET status = 'verified', updated_at = NOW() WHERE id = $1", [
      factor.id,
    ]);

    // Generate recovery codes if none exist yet
    const existingCodes = await query(
      "SELECT COUNT(*)::int AS cnt FROM public.mfa_recovery_codes WHERE user_id = $1 AND factor_type = 'totp' AND used_at IS NULL",
      [req.auth.userId]
    );
    let recoveryCodes = [];
    if ((existingCodes.rows[0]?.cnt || 0) === 0) {
      recoveryCodes = await replaceRecoveryCodes(req.auth.userId);
    }

    await recordSecurityLog(req.auth.userId, 'totp_enabled', `Added authenticator "${factor.friendly_name}".`);
    return res.json({
      success: true,
      factorId: factor.id,
      recoveryCodes,
    });
  })
);

totpRouter.put(
  '/factors/:id',
  asyncHandler(async (req, res) => {
    const name = String(req.body?.friendlyName || req.body?.name || '').trim().slice(0, 60);
    if (!name) return res.json({ success: false, message: 'Name is required.' });
    const upd = await query(
      "UPDATE auth.mfa_factors SET friendly_name = $1, updated_at = NOW() WHERE id = $2 AND user_id = $3 AND factor_type = 'totp' RETURNING id",
      [name, req.params.id, req.auth.userId]
    );
    if (upd.rows.length === 0) return res.json({ success: false, message: 'Authenticator not found.' });
    return res.json({ success: true });
  })
);

totpRouter.delete(
  '/factors/:id',
  asyncHandler(async (req, res) => {
    const del = await query(
      "DELETE FROM auth.mfa_factors WHERE id = $1 AND user_id = $2 AND factor_type = 'totp' RETURNING friendly_name",
      [req.params.id, req.auth.userId]
    );
    if (del.rows.length === 0) return res.json({ success: false, message: 'Authenticator not found.' });
    await recordSecurityLog(req.auth.userId, 'totp_removed', `Removed authenticator "${del.rows[0].friendly_name}".`);
    return res.json({ success: true });
  })
);

totpRouter.post(
  '/recovery-codes/regenerate',
  asyncHandler(async (req, res) => {
    const recoveryCodes = await replaceRecoveryCodes(req.auth.userId);
    await recordSecurityLog(req.auth.userId, 'recovery_codes_regenerated', 'Regenerated 2FA recovery codes.');
    return res.json({ success: true, recoveryCodes });
  })
);

async function replaceRecoveryCodes(userId) {
  await query("DELETE FROM public.mfa_recovery_codes WHERE user_id = $1 AND factor_type = 'totp'", [userId]);
  const codes = generateRecoveryCodes(8);
  for (const code of codes) {
    await query(
      `INSERT INTO public.mfa_recovery_codes (user_id, code_hash, factor_type)
       VALUES ($1, $2, 'totp')`,
      [userId, hashRecoveryCode(code)]
    );
  }
  await query('UPDATE public.profiles SET mfa_recovery_generated_at = NOW() WHERE id = $1', [userId]);
  return codes;
}
