import crypto from 'node:crypto';
import { query } from '../../db/pool.js';
import { getActiveCompany } from '../../middleware/auth.js';

/**
 * Resolves the caller's exact role and tenant/employee/supervisor scope from PostgreSQL
 * on EVERY request. Never trusts client-sent IDs for authorization (PDF p.16).
 */
export async function attachAccessContext(req, res, next) {
  try {
    const userId = req.auth?.userId;
    if (!userId) {
      return res.status(401).json({ success: false, message: 'Authentication required.' });
    }

    // Check active company membership (Admin / HR / Employee)
    const company = await getActiveCompany(userId);

    // Check external client supervisor scopes (restricted role inside the same mobile app)
    const supRes = await query(
      `SELECT id, company_id, client_name, project_code, site_id, assigned_worker_ids,
              valid_from, valid_to, is_active, supervisor_name, supervisor_email
         FROM public.external_supervisor_scopes
        WHERE user_id = $1
          AND is_active = TRUE
          AND valid_from <= CURRENT_DATE
          AND (valid_to IS NULL OR valid_to >= CURRENT_DATE)`,
      [userId]
    );

    if (company) {
      req.company = company;
      const loginRes = await query(
        `SELECT employee_id, login_role, blocked, deactivated_at, must_change_password
           FROM public.employee_logins
          WHERE company_id = $1 AND user_id = $2
          LIMIT 1`,
        [company.companyId, userId]
      );
      const loginRow = loginRes.rows[0] || null;
      if (loginRow?.blocked || loginRow?.deactivated_at) {
        return res.status(403).json({
          success: false,
          message: 'Your account has been deactivated. Contact HR.',
          code: 'ACCOUNT_DEACTIVATED',
        });
      }

      let employeeId = loginRow?.employee_id || null;
      if (!employeeId) {
        if (company.isAdmin) {
          employeeId = 'EMP-001';
        } else {
          const rRes = await query(
            'SELECT id FROM public.employee_roster WHERE company_id = $1 AND lower(email) = lower($2) LIMIT 1',
            [company.companyId, req.auth.email || '']
          );
          employeeId = rRes.rows[0]?.id || null;
        }
      }

      req.access = {
        companyId: company.companyId,
        employeeId,
        isAdmin: Boolean(company.isAdmin),
        isExternalSupervisor: supRes.rows.length > 0 && !company.isAdmin,
        role: company.isAdmin ? 'hr_admin' : supRes.rows.length > 0 ? 'external_supervisor' : 'employee',
        supervisorScopes: supRes.rows,
        mustChangePassword: Boolean(loginRow?.must_change_password),
      };
      return next();
    }

    // External client supervisor with NO internal company membership
    if (supRes.rows.length > 0) {
      const first = supRes.rows[0];
      req.company = { companyId: first.company_id, role: 'external_supervisor', isAdmin: false };
      req.access = {
        companyId: first.company_id,
        employeeId: null,
        isAdmin: false,
        isExternalSupervisor: true,
        role: 'external_supervisor',
        supervisorScopes: supRes.rows,
        mustChangePassword: false,
      };
      return next();
    }

    return res.status(403).json({
      success: false,
      message: 'No active organization membership or supervisor assignment found.',
    });
  } catch (err) {
    return next(err);
  }
}

export function requireHrAdmin(req, res, next) {
  if (!req.access?.isAdmin) {
    return res.status(403).json({
      success: false,
      message: 'HR / Administrator access is required.',
    });
  }
  return next();
}

export function requireSupervisorOrAdmin(req, res, next) {
  if (!req.access?.isAdmin && !req.access?.isExternalSupervisor) {
    return res.status(403).json({
      success: false,
      message: 'Supervisor or HR access is required.',
    });
  }
  return next();
}

/**
 * Checks whether an external supervisor is allowed to see/certify a specific employee & site.
 */
export function canSupervisorAccess(access, employeeId, siteId = null) {
  if (access?.isAdmin) return true;
  if (!access?.isExternalSupervisor) return false;
  return (access.supervisorScopes || []).some((scope) => {
    const siteMatch = !scope.site_id || !siteId || String(scope.site_id) === String(siteId);
    const workers = Array.isArray(scope.assigned_worker_ids) ? scope.assigned_worker_ids : [];
    const workerMatch = workers.length === 0 || workers.includes(employeeId);
    return siteMatch && workerMatch;
  });
}

/**
 * Appends an immutable audit trail event (PDF p.16).
 */
export async function logAudit({
  companyId,
  actorUserId,
  actorRole,
  entityType,
  entityId,
  action,
  oldValue = null,
  newValue = null,
  reason = null,
}) {
  try {
    await query(
      `INSERT INTO public.audit_events
        (id, company_id, actor_user_id, actor_role, entity_type, entity_id, action, old_value, new_value, reason)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,$10)`,
      [
        crypto.randomUUID(),
        companyId,
        actorUserId || null,
        actorRole || null,
        entityType,
        entityId ? String(entityId) : null,
        action,
        oldValue != null ? JSON.stringify(oldValue) : null,
        newValue != null ? JSON.stringify(newValue) : null,
        reason || null,
      ]
    );
  } catch (err) {
    console.warn('[AUDIT] failed to record:', action, err.message);
  }
}
