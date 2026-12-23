import { Router } from 'express';
import crypto from 'node:crypto';
import { query } from '../../db/pool.js';
import { asyncHandler } from '../../middleware/errors.js';
import { requireAuth, requireMfa, requireCompany, requireAdmin } from '../../middleware/auth.js';

function haversineMeters(lat1, lon1, lat2, lon2) {
  const R = 6371000;
  const toRad = (d) => (d * Math.PI) / 180;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

async function resolveEmployeeId(companyId, userId, email) {
  const loginRes = await query(
    'SELECT employee_id FROM public.employee_logins WHERE company_id = $1 AND user_id = $2 LIMIT 1',
    [companyId, userId]
  );
  if (loginRes.rows.length > 0) return loginRes.rows[0].employee_id;
  const rosterRes = await query(
    'SELECT id FROM public.employee_roster WHERE company_id = $1 AND lower(email) = lower($2) LIMIT 1',
    [companyId, email]
  );
  if (rosterRes.rows.length > 0) return rosterRes.rows[0].id;
  return 'EMP-001';
}

export const attendanceRouter = Router();
attendanceRouter.use(requireAuth, requireMfa, requireCompany);

attendanceRouter.get(
  '/overview',
  asyncHandler(async (req, res) => {
    const companyId = req.company.companyId;
    const today = req.query.date || new Date().toISOString().slice(0, 10);

    const [sitesRes, membersRes, recordsRes, rosterRes] = await Promise.all([
      query(
        `SELECT s.*, l.name, l.address, l.city, l.country, l.latitude, l.longitude, l.is_hq
           FROM public.attendance_sites s
           JOIN public.company_locations l ON l.id = s.location_id
          WHERE s.company_id = $1
          ORDER BY l.is_hq DESC, l.name ASC`,
        [companyId]
      ),
      query('SELECT site_id, employee_id FROM public.attendance_site_members WHERE company_id = $1', [companyId]),
      query(
        `SELECT * FROM public.attendance_records
          WHERE company_id = $1 AND work_date = $2
          ORDER BY check_in DESC NULLS LAST`,
        [companyId, today]
      ),
      query('SELECT id, name, role, avatar, department FROM public.employee_roster WHERE company_id = $1', [companyId]),
    ]);

    const rosterMap = new Map(rosterRes.rows.map((r) => [r.id, r]));
    const sites = sitesRes.rows.map((s) => {
      const assignedIds = membersRes.rows.filter((m) => m.site_id === s.id).map((m) => m.employee_id);
      const checkedIn = recordsRes.rows.filter((r) => r.site_id === s.id && r.check_in);
      const active = checkedIn.filter((r) => !r.check_out);
      return {
        id: s.id,
        locationId: s.location_id,
        name: s.name,
        address: s.address,
        city: s.city,
        country: s.country,
        latitude: s.latitude,
        longitude: s.longitude,
        radiusM: s.radius_m,
        startTime: s.start_time,
        endTime: s.end_time,
        requiredHours: Number(s.required_hours || 8),
        managerEmployeeId: s.manager_employee_id,
        assignedCount: assignedIds.length,
        presentCount: checkedIn.length,
        activeCount: active.length,
      };
    });

    const recentClocks = recordsRes.rows.map((r) => {
      const emp = rosterMap.get(r.employee_id);
      return {
        employeeId: r.employee_id,
        employeeName: emp?.name || (r.employee_id === 'EMP-001' ? 'Administrator' : r.employee_id),
        employeeRole: emp?.role || '',
        avatar: emp?.avatar || null,
        siteId: r.site_id,
        siteName: r.site || 'Headquarters',
        workDate: r.work_date,
        checkIn: r.check_in,
        checkOut: r.check_out,
        earlyOut: Boolean(r.early_out),
        earlyReason: r.early_reason,
      };
    });

    res.json({
      success: true,
      date: today,
      sites,
      recentClocks,
      totalPresent: recordsRes.rows.filter((r) => r.check_in).length,
      totalActive: recordsRes.rows.filter((r) => r.check_in && !r.check_out).length,
    });
  })
);

attendanceRouter.get(
  '/sites/config',
  asyncHandler(async (req, res) => {
    const companyId = req.company.companyId;
    const [locs, configured, roster] = await Promise.all([
      query('SELECT * FROM public.company_locations WHERE company_id = $1 ORDER BY is_hq DESC, name ASC', [companyId]),
      query('SELECT * FROM public.attendance_sites WHERE company_id = $1', [companyId]),
      query('SELECT id, name, role FROM public.employee_roster WHERE company_id = $1 ORDER BY name ASC', [companyId]),
    ]);
    res.json({
      success: true,
      locations: locs.rows,
      configuredSites: configured.rows,
      employees: [{ id: 'EMP-001', name: 'Administrator', role: 'Administrator' }, ...roster.rows],
    });
  })
);

attendanceRouter.put(
  '/sites/config',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const companyId = req.company.companyId;
    const sites = Array.isArray(req.body?.sites) ? req.body.sites : [];
    for (const s of sites) {
      if (!s.locationId) continue;
      if (s.enabled === false && s.id) {
        await query('DELETE FROM public.attendance_sites WHERE id = $1 AND company_id = $2', [s.id, companyId]);
        continue;
      }
      await query(
        `INSERT INTO public.attendance_sites
          (id, company_id, location_id, manager_employee_id, radius_m, start_time, end_time, required_hours, created_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
         ON CONFLICT (company_id, location_id) DO UPDATE SET
           manager_employee_id = EXCLUDED.manager_employee_id,
           radius_m = EXCLUDED.radius_m,
           start_time = EXCLUDED.start_time,
           end_time = EXCLUDED.end_time,
           required_hours = EXCLUDED.required_hours,
           updated_at = NOW()`,
        [
          s.id || crypto.randomUUID(),
          companyId,
          s.locationId,
          s.managerEmployeeId || 'EMP-001',
          Number(s.radiusM || 200),
          s.startTime || '09:00',
          s.endTime || '18:00',
          Number(s.requiredHours || 8),
          req.auth.userId,
        ]
      );
    }
    res.json({ success: true });
  })
);

attendanceRouter.get(
  '/sites/:siteId',
  asyncHandler(async (req, res) => {
    const companyId = req.company.companyId;
    const siteRes = await query(
      `SELECT s.*, l.name, l.address, l.city, l.country, l.latitude, l.longitude
         FROM public.attendance_sites s
         JOIN public.company_locations l ON l.id = s.location_id
        WHERE s.id = $1 AND s.company_id = $2 LIMIT 1`,
      [req.params.siteId, companyId]
    );
    if (siteRes.rows.length === 0) return res.json({ success: false, message: 'Site not found.' });

    const [membersRes, attRes] = await Promise.all([
      query(
        `SELECT m.employee_id, r.name, r.role, r.department, r.avatar
           FROM public.attendance_site_members m
           LEFT JOIN public.employee_roster r ON r.company_id = m.company_id AND r.id = m.employee_id
          WHERE m.site_id = $1 AND m.company_id = $2`,
        [req.params.siteId, companyId]
      ),
      query(
        `SELECT * FROM public.attendance_records
          WHERE company_id = $1 AND site_id = $2 AND work_date = CURRENT_DATE`,
        [companyId, req.params.siteId]
      ),
    ]);

    res.json({
      success: true,
      site: siteRes.rows[0],
      members: membersRes.rows,
      todayRecords: attRes.rows,
    });
  })
);

attendanceRouter.put(
  '/sites/:siteId/members',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const ids = Array.isArray(req.body?.employeeIds) ? req.body.employeeIds : [];
    const companyId = req.company.companyId;
    await query('DELETE FROM public.attendance_site_members WHERE site_id = $1 AND company_id = $2', [
      req.params.siteId,
      companyId,
    ]);
    for (const empId of ids) {
      await query(
        `INSERT INTO public.attendance_site_members (site_id, company_id, employee_id, assigned_by)
         VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,
        [req.params.siteId, companyId, empId, req.auth.userId]
      );
    }
    res.json({ success: true });
  })
);

attendanceRouter.post(
  '/sites/:siteId/transfer',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const { employeeId, targetSiteId } = req.body || {};
    if (!employeeId || !targetSiteId) {
      return res.json({ success: false, message: 'Employee and target site are required.' });
    }
    await query(
      'DELETE FROM public.attendance_site_members WHERE site_id = $1 AND company_id = $2 AND employee_id = $3',
      [req.params.siteId, req.company.companyId, employeeId]
    );
    await query(
      `INSERT INTO public.attendance_site_members (site_id, company_id, employee_id, assigned_by)
       VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,
      [targetSiteId, req.company.companyId, employeeId, req.auth.userId]
    );
    res.json({ success: true });
  })
);

attendanceRouter.get(
  '/sites/:siteId/members/:employeeId',
  asyncHandler(async (req, res) => {
    const records = await query(
      `SELECT * FROM public.attendance_records
        WHERE company_id = $1 AND site_id = $2 AND employee_id = $3
        ORDER BY work_date DESC LIMIT 60`,
      [req.company.companyId, req.params.siteId, req.params.employeeId]
    );
    res.json({ success: true, records: records.rows });
  })
);

async function handleGetMe(req, res) {
  const companyId = req.company.companyId;
  const employeeId = await resolveEmployeeId(companyId, req.auth.userId, req.auth.email);
  const [todayRes, siteRes] = await Promise.all([
    query(
      'SELECT * FROM public.attendance_records WHERE company_id = $1 AND employee_id = $2 AND work_date = CURRENT_DATE LIMIT 1',
      [companyId, employeeId]
    ),
    query(
      `SELECT s.*, l.name, l.address, l.latitude, l.longitude
         FROM public.attendance_site_members m
         JOIN public.attendance_sites s ON s.id = m.site_id
         JOIN public.company_locations l ON l.id = s.location_id
        WHERE m.company_id = $1 AND m.employee_id = $2
        LIMIT 1`,
      [companyId, employeeId]
    ),
  ]);

  res.json({
    success: true,
    employeeId,
    today: todayRes.rows[0] || null,
    site: siteRes.rows[0] || null,
  });
}

async function handlePunchIn(req, res, source = 'web') {
  const companyId = req.company.companyId;
  const employeeId = await resolveEmployeeId(companyId, req.auth.userId, req.auth.email);
  const { latitude, longitude, siteId, siteName } = req.body || {};

  let siteLabel = siteName || 'Headquarters';
  let resolvedSiteId = siteId || null;
  let requiredHours = 8;

  if (resolvedSiteId) {
    const siteRes = await query(
      `SELECT s.id, s.radius_m, s.required_hours, l.name, l.latitude, l.longitude
         FROM public.attendance_sites s
         JOIN public.company_locations l ON l.id = s.location_id
        WHERE s.id = $1 AND s.company_id = $2 LIMIT 1`,
      [resolvedSiteId, companyId]
    );
    if (siteRes.rows.length > 0) {
      const s = siteRes.rows[0];
      siteLabel = s.name;
      requiredHours = Number(s.required_hours || 8);
      if (latitude != null && longitude != null && s.latitude != null && s.longitude != null) {
        const dist = haversineMeters(Number(latitude), Number(longitude), Number(s.latitude), Number(s.longitude));
        if (s.radius_m && dist > Number(s.radius_m)) {
          return res.json({
            success: false,
            message: `You are ${Math.round(dist)}m away from ${s.name} (allowed radius: ${s.radius_m}m).`,
          });
        }
      }
    }
  }

  const ins = await query(
    `INSERT INTO public.attendance_records
      (company_id, employee_id, work_date, check_in, site, site_id, in_latitude, in_longitude, in_source, required_hours)
     VALUES ($1,$2,CURRENT_DATE,NOW(),$3,$4,$5,$6,$7,$8)
     ON CONFLICT (company_id, employee_id, work_date) DO UPDATE SET
       check_in = COALESCE(attendance_records.check_in, NOW()),
       site = EXCLUDED.site,
       site_id = EXCLUDED.site_id
     RETURNING *`,
    [companyId, employeeId, siteLabel, resolvedSiteId, latitude ?? null, longitude ?? null, source, requiredHours]
  );

  res.json({ success: true, record: ins.rows[0] });
}

async function handlePunchOut(req, res, source = 'web') {
  const companyId = req.company.companyId;
  const employeeId = await resolveEmployeeId(companyId, req.auth.userId, req.auth.email);
  const { latitude, longitude, earlyReason } = req.body || {};

  const curRes = await query(
    'SELECT * FROM public.attendance_records WHERE company_id = $1 AND employee_id = $2 AND work_date = CURRENT_DATE LIMIT 1',
    [companyId, employeeId]
  );
  if (curRes.rows.length === 0 || !curRes.rows[0].check_in) {
    return res.json({ success: false, message: 'You have not punched in today.' });
  }
  const cur = curRes.rows[0];
  const workedHours = (Date.now() - new Date(cur.check_in).getTime()) / 3600000;
  const earlyOut = workedHours < Number(cur.required_hours || 8);

  const upd = await query(
    `UPDATE public.attendance_records
        SET check_out = NOW(),
            out_latitude = $1,
            out_longitude = $2,
            out_source = $3,
            early_out = $4,
            early_reason = $5
      WHERE company_id = $6 AND employee_id = $7 AND work_date = CURRENT_DATE
      RETURNING *`,
    [latitude ?? null, longitude ?? null, source, earlyOut, earlyReason || null, companyId, employeeId]
  );

  res.json({ success: true, record: upd.rows[0], earlyOut });
}

attendanceRouter.get('/me', asyncHandler(handleGetMe));
attendanceRouter.post('/punch-in', asyncHandler((req, res) => handlePunchIn(req, res, 'web')));
attendanceRouter.post('/punch-out', asyncHandler((req, res) => handlePunchOut(req, res, 'web')));

// Mobile service routes (exact parity with mobile-service port 8040)
export const mobileServiceRouter = Router();
mobileServiceRouter.use(requireAuth, requireMfa, requireCompany);

mobileServiceRouter.get('/info', (req, res) => {
  res.json({
    success: true,
    service: 'xentra-mobile-api-node',
    version: '1.0.0',
    companyName: req.company.companyName,
  });
});
mobileServiceRouter.get('/attendance/me', asyncHandler(handleGetMe));
mobileServiceRouter.post('/attendance/punch-in', asyncHandler((req, res) => handlePunchIn(req, res, 'mobile')));
mobileServiceRouter.post('/attendance/punch-out', asyncHandler((req, res) => handlePunchOut(req, res, 'mobile')));
