import { verifyAccessToken } from '../utils/jwt.js';
import { query } from '../db/pool.js';

export async function requireAuth(req, res, next) {
  try {
    const authHeader = req.headers.authorization || '';
    if (!authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ success: false, message: 'Authentication required.' });
    }
    const token = authHeader.slice(7).trim();
    const payload = await verifyAccessToken(token);

    req.auth = {
      userId: String(payload.sub),
      email: String(payload.email || ''),
      sessionId: String(payload.sid || ''),
      mfaVerified: Boolean(payload.mfa),
      claims: payload,
    };
    return next();
  } catch {
    return res.status(401).json({ success: false, message: 'Invalid or expired access token.' });
  }
}

export function requireMfa(req, res, next) {
  if (!req.auth) {
    return res.status(401).json({ success: false, message: 'Authentication required.' });
  }
  if (!req.auth.mfaVerified) {
    return res.status(403).json({
      success: false,
      message: 'Complete the second-factor check first.',
      requiresMfa: true,
    });
  }
  return next();
}

/**
 * Look up the caller's active company membership.
 * Matches Java's CompanyAccessService.
 */
export async function getActiveCompany(userId) {
  const res = await query(
    `SELECT cm.company_id, cm.role, cm.role_source,
            c.name AS company_name, c.legal_name AS legal_company_name,
            c.logo_url, c.sector, c.mobile, c.founded_date, c.employee_count
       FROM public.company_memberships cm
       JOIN public.companies c ON c.id = cm.company_id
      WHERE cm.user_id = $1
      ORDER BY cm.created_at ASC
      LIMIT 1`,
    [userId]
  );
  if (res.rows.length === 0) return null;
  const row = res.rows[0];
  return {
    companyId: row.company_id,
    role: row.role,
    roleSource: row.role_source,
    isAdmin: ['owner', 'admin', 'administrator', 'hr_admin', 'super_admin'].includes(
      String(row.role || '').toLowerCase()
    ),
    companyName: row.company_name,
    legalCompanyName: row.legal_company_name,
    logoUrl: row.logo_url,
    sector: row.sector,
    mobile: row.mobile,
    foundedDate: row.founded_date,
    employeeCount: row.employee_count,
  };
}

export async function requireCompany(req, res, next) {
  try {
    const company = await getActiveCompany(req.auth.userId);
    if (!company) {
      return res.status(403).json({
        success: false,
        message: 'Complete company onboarding first.',
      });
    }
    req.company = company;
    return next();
  } catch (err) {
    return next(err);
  }
}

export function requireAdmin(req, res, next) {
  if (!req.company?.isAdmin) {
    return res.status(403).json({
      success: false,
      message: 'Administrator access is required.',
    });
  }
  return next();
}

export async function recordSecurityLog(userId, eventType, description) {
  try {
    await query('SELECT public.record_security_log($1, $2, $3)', [
      userId,
      eventType,
      description,
    ]);
  } catch (err) {
    // Fallback direct insert if eventType is outside the legacy function's allowlist
    try {
      await query(
        'INSERT INTO public.security_logs (user_id, event_type, description) VALUES ($1, $2, $3)',
        [userId, eventType, description]
      );
    } catch {
      console.warn('[SEC-LOG] skipped:', eventType, err.message);
    }
  }
}
