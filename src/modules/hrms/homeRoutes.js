import { Router } from 'express';
import { query } from '../../db/pool.js';
import { asyncHandler } from '../../middleware/errors.js';
import { requireAuth, requireMfa, requireCompany } from '../../middleware/auth.js';

export const homeRouter = Router();
homeRouter.use(requireAuth, requireMfa, requireCompany);

homeRouter.get(
  '/overview',
  asyncHandler(async (req, res) => {
    const companyId = req.company.companyId;
    const today = new Date().toISOString().slice(0, 10);

    const [
      rosterRes,
      detailsRes,
      deptRes,
      locRes,
      todayAttRes,
      weekAttRes,
      totpRes,
      passkeyRes,
      sessRes,
      expRes,
    ] = await Promise.all([
      query('SELECT id, name, department, role, status, avatar, joined_date FROM public.employee_roster WHERE company_id = $1', [companyId]),
      query('SELECT employee_id, residency_status, work_pass_type FROM public.employee_details WHERE company_id = $1', [companyId]),
      query(
        `SELECT id, name, department_type, palette_index, icon_name, status
           FROM public.departments
          WHERE organization_id = $1
          ORDER BY name ASC`,
        [companyId]
      ),
      query('SELECT id, name, address, city, country, latitude, longitude, is_hq FROM public.company_locations WHERE company_id = $1 ORDER BY is_hq DESC, name ASC', [companyId]),
      query('SELECT employee_id, site, check_in, check_out FROM public.attendance_records WHERE company_id = $1 AND work_date = $2', [companyId, today]),
      query(
        `SELECT work_date::text AS date, COUNT(DISTINCT employee_id)::int AS present
           FROM public.attendance_records
          WHERE company_id = $1 AND work_date >= CURRENT_DATE - INTERVAL '6 days'
          GROUP BY work_date
          ORDER BY work_date ASC`,
        [companyId]
      ),
      query("SELECT COUNT(*)::int AS cnt FROM auth.mfa_factors WHERE user_id = $1 AND factor_type = 'totp' AND status = 'verified'", [req.auth.userId]),
      query('SELECT COUNT(*)::int AS cnt FROM public.user_passkeys WHERE user_id = $1', [req.auth.userId]),
      query('SELECT COUNT(*)::int AS cnt FROM public.user_sessions WHERE user_id = $1 AND is_revoked = FALSE', [req.auth.userId]),
      query(
        `SELECT employee_id, work_pass_expiry_date, passport_expiry_date, identity_doc_expiry_date
           FROM public.employee_details
          WHERE company_id = $1
            AND (
              (work_pass_expiry_date IS NOT NULL AND work_pass_expiry_date <= (CURRENT_DATE + INTERVAL '90 days')::text)
              OR (passport_expiry_date IS NOT NULL AND passport_expiry_date <= (CURRENT_DATE + INTERVAL '90 days')::text)
              OR (identity_doc_expiry_date IS NOT NULL AND identity_doc_expiry_date <= (CURRENT_DATE + INTERVAL '90 days')::text)
            )`,
        [companyId]
      ),
    ]);

    const employees = rosterRes.rows;
    const totalEmployees = Math.max(1, employees.length + 1); // +1 administrator

    // Category breakdown
    const categoryMap = { Citizen: 0, PR: 0, EP: 0, 'S Pass': 0, 'Work Permit': 0, Other: 0 };
    const seenIds = new Set();
    for (const d of detailsRes.rows) {
      seenIds.add(d.employee_id);
      const val = String(d.residency_status || d.work_pass_type || '').toLowerCase();
      if (val.includes('citizen')) categoryMap.Citizen++;
      else if (val.includes('pr') || val.includes('permanent')) categoryMap.PR++;
      else if (val.includes('ep') || val.includes('employment pass')) categoryMap.EP++;
      else if (val.includes('s pass') || val.includes('spass')) categoryMap['S Pass']++;
      else if (val.includes('work permit') || val.includes('wp')) categoryMap['Work Permit']++;
      else categoryMap.Other++;
    }
    const unassignedCount = Math.max(0, totalEmployees - seenIds.size);
    categoryMap.Other += unassignedCount;

    // Teams by head count
    const teams = deptRes.rows.map((d) => {
      const members = employees.filter(
        (e) => String(e.department || '').toLowerCase() === String(d.name || '').toLowerCase()
      );
      return {
        id: d.id,
        name: d.name,
        type: d.department_type,
        paletteIndex: d.palette_index,
        iconName: d.icon_name,
        count: members.length,
        avatars: members.slice(0, 4).map((m) => ({ name: m.name, avatar: m.avatar })),
      };
    }).sort((a, b) => b.count - a.count);

    // Live sites with checked-in count today
    const liveSites = locRes.rows.map((loc) => {
      const activeCount = todayAttRes.rows.filter(
        (a) => a.check_in && !a.check_out && String(a.site || '').toLowerCase() === String(loc.name || '').toLowerCase()
      ).length;
      return {
        id: loc.id,
        name: loc.name,
        address: loc.address,
        city: loc.city,
        country: loc.country,
        latitude: loc.latitude,
        longitude: loc.longitude,
        isHq: Boolean(loc.is_hq),
        activeCount,
      };
    });

    // Weekly attendance series (last 7 days)
    const weekMap = new Map(weekAttRes.rows.map((r) => [r.date, r.present]));
    const weeklyAttendance = [];
    for (let i = 6; i >= 0; i--) {
      const d = new Date();
      d.setDate(d.getDate() - i);
      const iso = d.toISOString().slice(0, 10);
      weeklyAttendance.push({
        date: iso,
        label: d.toLocaleDateString('en-US', { weekday: 'short' }),
        present: weekMap.get(iso) || 0,
        total: totalEmployees,
      });
    }

    // Recent activity
    const recentActivity = todayAttRes.rows.length > 0
      ? todayAttRes.rows.slice(0, 5).map((a) => ({
          type: a.check_out ? 'check_out' : 'check_in',
          title: `${a.employee_id} ${a.check_out ? 'punched out' : 'punched in'}`,
          subtitle: a.site || 'Headquarters',
          timestamp: a.check_out || a.check_in,
        }))
      : employees.slice(0, 5).map((e) => ({
          type: 'onboard',
          title: `${e.name} joined`,
          subtitle: `${e.role || 'Team Member'} · ${e.department || 'Unassigned'}`,
          timestamp: e.joined_date,
        }));

    res.json({
      success: true,
      company: {
        name: req.company.companyName,
        logoUrl: req.company.logoUrl,
      },
      totalEmployees,
      presentToday: todayAttRes.rows.length,
      categories: Object.entries(categoryMap).map(([label, count]) => ({ label, count })),
      teams,
      liveSites,
      weeklyAttendance,
      recentActivity,
      expiryAlertCount: req.company.isAdmin ? expRes.rows.length : 0,
      security: {
        totpCount: totpRes.rows[0]?.cnt || 0,
        passkeyCount: passkeyRes.rows[0]?.cnt || 0,
        activeSessions: sessRes.rows[0]?.cnt || 0,
      },
    });
  })
);
