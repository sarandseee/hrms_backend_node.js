import { Router } from 'express';
import crypto from 'node:crypto';
import { query, withTransaction } from '../../db/pool.js';
import { env } from '../../config/env.js';
import { asyncHandler } from '../../middleware/errors.js';
import { requireAuth, requireMfa } from '../../middleware/auth.js';
import { hashToken } from '../../utils/jwt.js';
import { hashPassword, findUserByEmail } from '../auth/authService.js';
import { attachAccessContext, requireHrAdmin, logAudit } from './rbac.js';

// ---------------------------------------------------------------------------
// Public Password Reset REQUEST flow (PDF p.3):
// Employees CANNOT self-reset passwords. They submit a request; HR approves it
// and issues a single-use expiring token. Response NEVER reveals account existence.
// ---------------------------------------------------------------------------
export const publicResetRequestRouter = Router();

publicResetRequestRouter.post(
  '/reset-request',
  asyncHandler(async (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const reason = String(req.body?.reason || '').trim().slice(0, 500);
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.json({ success: false, message: 'Enter a valid email address.' });
    }

    const user = await findUserByEmail(email);
    let companyId = null;
    let employeeId = null;
    if (user) {
      const loginRes = await query(
        'SELECT company_id, employee_id FROM public.employee_logins WHERE user_id = $1 LIMIT 1',
        [user.id]
      );
      if (loginRes.rows.length > 0) {
        companyId = loginRes.rows[0].company_id;
        employeeId = loginRes.rows[0].employee_id;
      } else {
        const memRes = await query(
          'SELECT company_id FROM public.company_memberships WHERE user_id = $1 LIMIT 1',
          [user.id]
        );
        companyId = memRes.rows[0]?.company_id || null;
      }

      await query(
        `INSERT INTO public.password_reset_requests
          (id, company_id, user_id, employee_id, email, reason, status)
         VALUES ($1,$2,$3,$4,$5,$6,'pending')`,
        [crypto.randomUUID(), companyId, user.id, employeeId, email, reason || null]
      );
    }

    // Generic message so unauthenticated callers cannot probe account existence
    return res.json({
      success: true,
      message: 'If an eligible account matches that email, a reset request has been sent to HR for verification.',
    });
  })
);

publicResetRequestRouter.post(
  '/reset-complete',
  asyncHandler(async (req, res) => {
    const rawToken = String(req.body?.token || '').trim();
    const newPassword = String(req.body?.newPassword || '');
    if (!rawToken || newPassword.length < 8) {
      return res.json({ success: false, message: 'Valid reset token and password (min 8 chars) are required.' });
    }

    const tokenHash = hashToken(rawToken);
    const reqRes = await query(
      `SELECT * FROM public.password_reset_requests
        WHERE token_hash = $1 AND status = 'approved' LIMIT 1`,
      [tokenHash]
    );
    if (reqRes.rows.length === 0) {
      return res.json({ success: false, message: 'Invalid or already used reset token.' });
    }
    const r = reqRes.rows[0];
    if (!r.token_expires_at || new Date(r.token_expires_at).getTime() < Date.now()) {
      await query("UPDATE public.password_reset_requests SET status = 'expired' WHERE id = $1", [r.id]);
      return res.json({ success: false, message: 'This reset token has expired. Request a new reset from HR.' });
    }

    const pwdHash = await hashPassword(newPassword);
    await withTransaction(async (client) => {
      await client.query('UPDATE auth.users SET encrypted_password = $1, updated_at = NOW() WHERE id = $2', [
        pwdHash,
        r.user_id,
      ]);
      await client.query(
        'UPDATE public.employee_logins SET must_change_password = FALSE, updated_at = NOW() WHERE user_id = $1',
        [r.user_id]
      );
      await client.query(
        "UPDATE public.password_reset_requests SET status = 'completed', completed_at = NOW(), token_hash = NULL WHERE id = $1",
        [r.id]
      );
      // PDF p.3: revoke ALL old sessions immediately after authorised password reset
      await client.query('UPDATE public.user_sessions SET is_revoked = TRUE WHERE user_id = $1', [r.user_id]);
      await client.query(
        'UPDATE auth.refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL',
        [r.user_id]
      );
    });

    if (r.company_id) {
      await logAudit({
        companyId: r.company_id,
        actorUserId: r.user_id,
        actorRole: 'employee',
        entityType: 'password_reset_request',
        entityId: r.id,
        action: 'PASSWORD_RESET_COMPLETED_SESSIONS_REVOKED',
      });
    }

    return res.json({ success: true, message: 'Password updated. All previous sessions have been revoked.' });
  })
);

// ---------------------------------------------------------------------------
// Authenticated HR Lifecycle Management (PDF p.3, p.14, p.16)
// ---------------------------------------------------------------------------
export const lifecycleRouter = Router();
lifecycleRouter.use(requireAuth, requireMfa, attachAccessContext);

// Current caller's identity/role/scopes — useful for React Native role routing
lifecycleRouter.get('/me', (req, res) => {
  res.json({
    success: true,
    userId: req.auth.userId,
    email: req.auth.email,
    access: req.access,
  });
});

// HR creates an employee login account (no public employee signup)
lifecycleRouter.post(
  '/accounts/provision',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const { employeeId, email, tempPassword, role = 'employee' } = req.body || {};
    const cleanEmail = String(email || '').trim().toLowerCase();
    if (!employeeId || !cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      return res.json({ success: false, message: 'Employee ID and valid email are required.' });
    }
    const generatedTemp = tempPassword && String(tempPassword).length >= 8
      ? String(tempPassword)
      : `Xp!${crypto.randomBytes(6).toString('base64url')}`;

    const empRes = await query(
      'SELECT id, name FROM public.employee_roster WHERE company_id = $1 AND id = $2 LIMIT 1',
      [req.access.companyId, employeeId]
    );
    if (empRes.rows.length === 0) {
      return res.json({ success: false, message: 'Employee not found in roster.' });
    }

    let user = await findUserByEmail(cleanEmail);
    const pwdHash = await hashPassword(generatedTemp);

    await withTransaction(async (client) => {
      let userId = user?.id;
      if (!userId) {
        userId = crypto.randomUUID();
        await client.query(
          `INSERT INTO auth.users (id, aud, role, email, encrypted_password, email_confirmed_at, raw_app_meta_data, raw_user_meta_data)
           VALUES ($1, 'authenticated', 'authenticated', $2, $3, NOW(), $4::jsonb, $5::jsonb)`,
          [
            userId,
            cleanEmail,
            pwdHash,
            JSON.stringify({ provider: 'email', provisionedByHr: true }),
            JSON.stringify({ full_name: empRes.rows[0].name }),
          ]
        );
        await client.query(
          `INSERT INTO public.profiles (id, full_name, is_onboarded)
           VALUES ($1, $2, TRUE) ON CONFLICT (id) DO NOTHING`,
          [userId, empRes.rows[0].name]
        );
      }

      await client.query(
        `INSERT INTO public.company_memberships (id, company_id, user_id, role)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT DO NOTHING`,
        [crypto.randomUUID(), req.access.companyId, userId, role === 'hr_admin' ? 'admin' : 'employee']
      );

      await client.query(
        `INSERT INTO public.employee_logins
          (company_id, employee_id, user_id, login_role, blocked, must_change_password, activated_at, updated_at)
         VALUES ($1,$2,$3,$4,FALSE,TRUE,NOW(),NOW())
         ON CONFLICT (company_id, employee_id) DO UPDATE SET
           user_id = EXCLUDED.user_id, login_role = EXCLUDED.login_role,
           blocked = FALSE, deactivated_at = NULL, must_change_password = TRUE, updated_at = NOW()`,
        [req.access.companyId, employeeId, userId, role]
      );
    });

    await logAudit({
      companyId: req.access.companyId,
      actorUserId: req.auth.userId,
      actorRole: req.access.role,
      entityType: 'employee_account',
      entityId: employeeId,
      action: 'ACCOUNT_PROVISIONED',
      newValue: { email: cleanEmail, role },
    });

    if (env.auth.devLogOtp) {
      console.log(`[HR-PROVISION:DEV] employee=${employeeId} email=${cleanEmail} tempPassword=${generatedTemp}`);
    }

    res.json({
      success: true,
      employeeId,
      email: cleanEmail,
      temporaryCredentialIssued: true,
      ...(env.nodeEnv === 'development' ? { devTemporaryPassword: generatedTemp } : {}),
    });
  })
);

// HR deactivates / offboards employee & revokes ALL active sessions immediately (PDF p.3, p.14)
lifecycleRouter.post(
  '/accounts/:employeeId/deactivate',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const empId = req.params.employeeId;
    const reason = String(req.body?.reason || 'Offboarded by HR').trim();
    if (empId === 'EMP-001') {
      return res.json({ success: false, message: 'Cannot deactivate primary administrator.' });
    }

    const loginRes = await query(
      'SELECT user_id FROM public.employee_logins WHERE company_id = $1 AND employee_id = $2 LIMIT 1',
      [req.access.companyId, empId]
    );
    const userId = loginRes.rows[0]?.user_id || null;

    await withTransaction(async (client) => {
      await client.query(
        "UPDATE public.employee_roster SET status = 'Inactive', updated_at = NOW() WHERE company_id = $1 AND id = $2",
        [req.access.companyId, empId]
      );
      await client.query(
        `UPDATE public.employee_logins
            SET blocked = TRUE, deactivated_at = NOW(), updated_at = NOW()
          WHERE company_id = $1 AND employee_id = $2`,
        [req.access.companyId, empId]
      );
      await client.query(
        'DELETE FROM public.attendance_site_members WHERE company_id = $1 AND employee_id = $2',
        [req.access.companyId, empId]
      );
      if (userId) {
        await client.query('UPDATE public.user_sessions SET is_revoked = TRUE WHERE user_id = $1', [userId]);
        await client.query(
          'UPDATE auth.refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL',
          [userId]
        );
      }
    });

    await logAudit({
      companyId: req.access.companyId,
      actorUserId: req.auth.userId,
      actorRole: req.access.role,
      entityType: 'employee_account',
      entityId: empId,
      action: 'ACCOUNT_DEACTIVATED_OFFBOARDED',
      reason,
    });

    res.json({ success: true, message: `Employee ${empId} deactivated and all sessions revoked.` });
  })
);

// List password reset requests for HR
lifecycleRouter.get(
  '/reset-requests',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const rows = await query(
      `SELECT id, employee_id AS "employeeId", email, reason, status,
              requested_at AS "requestedAt", decided_at AS "decidedAt",
              decision_note AS "decisionNote", completed_at AS "completedAt"
         FROM public.password_reset_requests
        WHERE company_id = $1
        ORDER BY requested_at DESC LIMIT 100`,
      [req.access.companyId]
    );
    res.json({ success: true, requests: rows.rows });
  })
);

// HR approves/rejects a reset request (issues single-use expiring token, never shows existing password)
lifecycleRouter.post(
  '/reset-requests/:id/decide',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const { decision, note } = req.body || {};
    if (!['approved', 'rejected'].includes(decision)) {
      return res.json({ success: false, message: 'Decision must be approved or rejected.' });
    }

    const existing = await query(
      'SELECT * FROM public.password_reset_requests WHERE id = $1 AND company_id = $2 LIMIT 1',
      [req.params.id, req.access.companyId]
    );
    if (existing.rows.length === 0) return res.json({ success: false, message: 'Request not found.' });
    const r = existing.rows[0];
    if (r.status !== 'pending') return res.json({ success: false, message: 'Request already decided.' });

    let rawToken = null;
    let tokenHash = null;
    let expiresAt = null;
    if (decision === 'approved') {
      rawToken = crypto.randomBytes(24).toString('base64url');
      tokenHash = hashToken(rawToken);
      expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);
    }

    await query(
      `UPDATE public.password_reset_requests
          SET status = $1, token_hash = $2, token_expires_at = $3,
              decided_by = $4, decided_at = NOW(), decision_note = $5
        WHERE id = $6`,
      [decision, tokenHash, expiresAt, req.auth.userId, note || null, r.id]
    );

    await logAudit({
      companyId: req.access.companyId,
      actorUserId: req.auth.userId,
      actorRole: req.access.role,
      entityType: 'password_reset_request',
      entityId: r.id,
      action: `PASSWORD_RESET_${decision.toUpperCase()}`,
      reason: note || null,
    });

    res.json({
      success: true,
      status: decision,
      ...(rawToken ? { singleUseResetToken: rawToken, expiresAt: expiresAt.toISOString() } : {}),
    });
  })
);

// Unified immutable audit log viewer
lifecycleRouter.get(
  '/audit-events',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const limit = Math.min(200, Math.max(1, Number(req.query.limit || 100)));
    const rows = await query(
      `SELECT id, actor_user_id AS "actorUserId", actor_role AS "actorRole",
              entity_type AS "entityType", entity_id AS "entityId",
              action, old_value AS "oldValue", new_value AS "newValue",
              reason, created_at AS "createdAt"
         FROM public.audit_events
        WHERE company_id = $1
        ORDER BY created_at DESC LIMIT $2`,
      [req.access.companyId, limit]
    );
    res.json({ success: true, events: rows.rows });
  })
);

// Live versioned API contract metadata for React Native integration (PDF p.2, p.17)
export const contractRouter = Router();
contractRouter.get('/contract', (_req, res) => {
  res.json({
    version: '2.0.0',
    backend: 'node-express-postgresql',
    authScheme: 'Bearer RS256 JWT (refresh rotation)',
    endpoints: {
      auth: '/api/v1/auth/authentication/*',
      resetRequest: 'POST /api/v1/auth/reset-request',
      resetComplete: 'POST /api/v1/auth/reset-complete',
      me: 'GET /api/v1/hrms/lifecycle/me',
      privateFiles: '/api/v1/hrms/private-files/*',
      profileChangeRequests: '/api/v1/hrms/profile-requests/*',
      attendanceV2Web: '/api/v1/hrms/v2/attendance/*',
      attendanceV2Mobile: '/api/v1/mobile/v2/attendance/*',
      offlineBatchSync: 'POST /api/v1/mobile/v2/attendance/sync',
      supervisors: '/api/v1/hrms/supervisors/*',
      timesheets: '/api/v1/hrms/timesheets/*',
      leave: '/api/v1/hrms/leave/*',
      payroll: '/api/v1/hrms/payroll/*',
      claims: '/api/v1/hrms/claims/*',
      career: '/api/v1/hrms/career/*',
      intelligence: '/api/v1/hrms/intelligence/*',
      paynote: '/api/v1/hrms/paynote/*',
    },
  });
});
