import { Router } from 'express';
import crypto from 'node:crypto';
import { query, withTransaction } from '../../db/pool.js';
import { asyncHandler } from '../../middleware/errors.js';
import { requireAuth, requireMfa } from '../../middleware/auth.js';
import { hashPassword, findUserByEmail } from '../auth/authService.js';
import {
  attachAccessContext,
  requireHrAdmin,
  requireSupervisorOrAdmin,
  canSupervisorAccess,
  logAudit,
} from './rbac.js';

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

/**
 * Core idempotent attendance event processor (shared by Web, Mobile & Offline Sync).
 * Implements PDF p.5, p.6, p.17 rules:
 *  - Duplicate eventId returns original outcome (idempotent retry)
 *  - Prevents simultaneous open sessions across multiple sites
 *  - Validates GPS radius & flags clock skew / missing evidence / stale assignment
 *  - Never silently discards or overwrites original entries
 */
async function processAttendanceEvent({ companyId, employeeId, event, source = 'MOBILE' }) {
  const eventId = String(event.eventId || crypto.randomUUID()).trim();
  const workDate = event.workDate || new Date().toISOString().slice(0, 10);

  // 1. Idempotency check
  const dupRes = await query(
    'SELECT * FROM public.attendance_events WHERE event_id = $1 LIMIT 1',
    [eventId]
  );
  if (dupRes.rows.length > 0) {
    const existing = dupRes.rows[0];
    return {
      duplicate: true,
      eventId,
      recordId: existing.id,
      status: existing.verification_status,
      serverReceivedAt: existing.server_received_at,
      revision: existing.revision,
      flagReasons: existing.flag_reasons || [],
    };
  }

  // 2. Look up site configuration
  const siteId = event.siteId || null;
  let site = null;
  if (siteId) {
    const sRes = await query(
      `SELECT s.*, l.name, l.latitude, l.longitude
         FROM public.attendance_sites s
         JOIN public.company_locations l ON l.id = s.location_id
        WHERE s.id = $1 AND s.company_id = $2 LIMIT 1`,
      [siteId, companyId]
    );
    site = sRes.rows[0] || null;
  }

  const mode = site?.attendance_mode || (String(event.mode || 'GPS').toUpperCase() === 'MANUAL' ? 'MANUAL' : 'GPS');
  const eventType = String(event.eventType || (mode === 'MANUAL' ? 'MANUAL_ENTRY' : 'CLOCK_IN')).toUpperCase();
  const flags = [];

  // 3. Validate site assignment at event time
  if (siteId) {
    const assignRes = await query(
      `SELECT 1 FROM public.attendance_site_members
        WHERE company_id = $1 AND site_id = $2 AND employee_id = $3 LIMIT 1`,
      [companyId, siteId, employeeId]
    );
    if (assignRes.rows.length === 0) {
      flags.push('UNASSIGNED_OR_STALE_SITE');
    }
  }

  // 4. Timestamp plausibility (flag > 15 min clock skew into future or > 14 days old)
  const deviceTs = event.deviceCapturedAt ? new Date(event.deviceCapturedAt) : new Date();
  const skewMs = deviceTs.getTime() - Date.now();
  if (skewMs > 15 * 60 * 1000) flags.push('FUTURE_CLOCK_SKEW');
  if (Date.now() - deviceTs.getTime() > 14 * 86400 * 1000) flags.push('DELAYED_OFFLINE_SYNC');

  // 5. GPS geofence validation
  let status = 'accepted';
  if (mode === 'GPS' && eventType === 'CLOCK_IN') {
    if (event.latitude == null || event.longitude == null) {
      flags.push('MISSING_GPS');
    } else if (site?.latitude != null && site?.longitude != null) {
      const dist = haversineMeters(Number(event.latitude), Number(event.longitude), Number(site.latitude), Number(site.longitude));
      if (site.radius_m && dist > Number(site.radius_m)) {
        flags.push(`OUTSIDE_GEOFENCE_${Math.round(dist)}M`);
      }
    }
  }

  // 6. Prevent simultaneous open session on another site (PDF p.5: clock out of A before clock in at B)
  if (eventType === 'CLOCK_IN') {
    const openRes = await query(
      `SELECT id, site_id, site_name FROM public.attendance_events
        WHERE company_id = $1 AND employee_id = $2 AND work_date = $3
          AND event_type = 'CLOCK_IN' AND clock_out_at IS NULL
        LIMIT 1`,
      [companyId, employeeId, workDate]
    );
    if (openRes.rows.length > 0 && String(openRes.rows[0].site_id) !== String(siteId)) {
      return {
        rejected: true,
        eventId,
        status: 'rejected',
        message: `Clock out of ${openRes.rows[0].site_name || 'your previous site'} before clocking in at a new site.`,
      };
    }
  }

  // 7. Handle CLOCK_OUT by closing open session while preserving immutable GPS trail
  if (eventType === 'CLOCK_OUT') {
    const openRes = await query(
      `SELECT * FROM public.attendance_events
        WHERE company_id = $1 AND employee_id = $2 AND work_date = $3
          AND event_type = 'CLOCK_IN' AND clock_out_at IS NULL
        ORDER BY clock_in_at DESC LIMIT 1`,
      [companyId, employeeId, workDate]
    );
    if (openRes.rows.length > 0) {
      const open = openRes.rows[0];
      const outTime = event.clockOutAt ? new Date(event.clockOutAt) : deviceTs;
      const hours = Math.max(0, (outTime.getTime() - new Date(open.clock_in_at).getTime()) / 3600000);
      const upd = await query(
        `UPDATE public.attendance_events
            SET clock_out_at = $1, out_latitude = $2, out_longitude = $3,
                declared_hours = $4, verification_status = $5,
                revision = revision + 1, updated_at = NOW()
          WHERE id = $6 RETURNING *`,
        [
          outTime,
          event.latitude ?? null,
          event.longitude ?? null,
          Number(hours.toFixed(2)),
          open.flag_reasons?.length ? 'needs_review' : 'supervisor_pending',
          open.id,
        ]
      );
      return {
        eventId,
        recordId: upd.rows[0].id,
        status: upd.rows[0].verification_status,
        declaredHours: Number(upd.rows[0].declared_hours),
        serverReceivedAt: upd.rows[0].updated_at,
        revision: upd.rows[0].revision,
        flagReasons: upd.rows[0].flag_reasons || [],
      };
    }
  }

  // 8. Calculate declared hours for MANUAL entries (preserve ALL actual hours, no truncation - PDF p.11)
  let declaredHours = event.declaredHours != null ? Number(event.declaredHours) : null;
  const clockInAt = event.clockInAt ? new Date(event.clockInAt) : eventType === 'CLOCK_IN' ? deviceTs : null;
  const clockOutAt = event.clockOutAt ? new Date(event.clockOutAt) : null;
  const breakMinutes = Number(event.breakMinutes || 0);

  if (mode === 'MANUAL') {
    status = flags.length ? 'needs_review' : 'supervisor_pending';
    if (declaredHours == null && clockInAt && clockOutAt) {
      declaredHours = Math.max(0, (clockOutAt.getTime() - clockInAt.getTime()) / 3600000 - breakMinutes / 60);
      declaredHours = Number(declaredHours.toFixed(2));
    }
    // Check overlap with existing manual/GPS entries on same work date
    if (clockInAt && clockOutAt) {
      const ovRes = await query(
        `SELECT id FROM public.attendance_events
          WHERE company_id = $1 AND employee_id = $2 AND work_date = $3
            AND clock_in_at IS NOT NULL AND clock_out_at IS NOT NULL
            AND clock_in_at < $5 AND clock_out_at > $4
          LIMIT 1`,
        [companyId, employeeId, workDate, clockInAt, clockOutAt]
      );
      if (ovRes.rows.length > 0) {
        flags.push('OVERLAPPING_TIME_RANGE');
        status = 'needs_review';
      }
    }
  } else if (flags.length > 0) {
    status = 'needs_review';
  }

  const recordId = crypto.randomUUID();
  const ins = await query(
    `INSERT INTO public.attendance_events
      (id, company_id, employee_id, site_id, site_name, event_id, work_date, mode, event_type,
       device_captured_at, clock_in_at, clock_out_at, in_latitude, in_longitude, break_minutes,
       declared_hours, evidence_file_id, source, verification_status, flag_reasons, raw_payload)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20::jsonb,$21::jsonb)
     RETURNING *`,
    [
      recordId,
      companyId,
      employeeId,
      siteId,
      site?.name || event.siteName || 'Headquarters',
      eventId,
      workDate,
      mode,
      eventType,
      deviceTs,
      clockInAt,
      clockOutAt,
      event.latitude ?? null,
      event.longitude ?? null,
      breakMinutes,
      declaredHours,
      event.evidenceFileId || null,
      source,
      status,
      JSON.stringify(flags),
      JSON.stringify(event),
    ]
  );

  return {
    eventId,
    recordId: ins.rows[0].id,
    status: ins.rows[0].verification_status,
    serverReceivedAt: ins.rows[0].server_received_at,
    revision: ins.rows[0].revision,
    declaredHours,
    flagReasons: flags,
  };
}

// ---------------------------------------------------------------------------
// Attendance v2 Router (Web + Mobile share identical validation logic)
// ---------------------------------------------------------------------------
export const attendanceV2Router = Router();
attendanceV2Router.use(requireAuth, requireMfa, attachAccessContext);

// Mobile: authorised sites for current employee (with configured mode GPS / MANUAL)
attendanceV2Router.get(
  '/my-sites',
  asyncHandler(async (req, res) => {
    const empId = req.access.employeeId;
    if (!empId) return res.json({ success: true, sites: [] });
    const rows = await query(
      `SELECT s.id, l.name, l.address, l.city, l.latitude, l.longitude,
              s.radius_m AS "radiusM", s.start_time AS "startTime", s.end_time AS "endTime",
              s.required_hours AS "requiredHours", s.attendance_mode AS mode,
              s.timezone, s.grace_period_minutes AS "gracePeriodMinutes",
              s.project_code AS "projectCode", s.client_name AS "clientName"
         FROM public.attendance_site_members m
         JOIN public.attendance_sites s ON s.id = m.site_id
         JOIN public.company_locations l ON l.id = s.location_id
        WHERE m.company_id = $1 AND m.employee_id = $2
        ORDER BY l.is_hq DESC, l.name ASC`,
      [req.access.companyId, empId]
    );
    res.json({ success: true, sites: rows.rows });
  })
);

// Single event submission (GPS or MANUAL)
attendanceV2Router.post(
  '/events',
  asyncHandler(async (req, res) => {
    const empId = req.access.employeeId;
    if (!empId) return res.status(403).json({ success: false, message: 'No employee profile linked.' });
    const result = await processAttendanceEvent({
      companyId: req.access.companyId,
      employeeId: empId,
      event: req.body || {},
      source: req.body?.source || 'MOBILE',
    });
    if (result.rejected) return res.json({ success: false, ...result });
    res.json({ success: true, ...result });
  })
);

// Offline batch sync with idempotent eventId (PDF p.6, p.17)
attendanceV2Router.post(
  '/sync',
  asyncHandler(async (req, res) => {
    const empId = req.access.employeeId;
    if (!empId) return res.status(403).json({ success: false, message: 'No employee profile linked.' });
    const events = Array.isArray(req.body?.events) ? req.body.events : [];
    const results = [];
    for (const ev of events) {
      const outcome = await processAttendanceEvent({
        companyId: req.access.companyId,
        employeeId: empId,
        event: ev,
        source: 'OFFLINE',
      });
      results.push(outcome);
    }
    res.json({ success: true, serverTime: new Date().toISOString(), results });
  })
);

// List attendance events (HR sees all, employee sees own, supervisor sees assigned workers only!)
attendanceV2Router.get(
  '/events',
  asyncHandler(async (req, res) => {
    const companyId = req.access.companyId;
    const statusFilter = req.query.status ? String(req.query.status) : null;
    const dateFilter = req.query.workDate ? String(req.query.workDate) : null;

    if (req.access.isAdmin) {
      const rows = await query(
        `SELECT e.*, r.name AS employee_name
           FROM public.attendance_events e
           LEFT JOIN public.employee_roster r ON r.company_id = e.company_id AND r.id = e.employee_id
          WHERE e.company_id = $1
            AND ($2::text IS NULL OR e.verification_status = $2)
            AND ($3::date IS NULL OR e.work_date = $3::date)
          ORDER BY e.work_date DESC, e.server_received_at DESC LIMIT 200`,
        [companyId, statusFilter, dateFilter]
      );
      return res.json({ success: true, events: rows.rows });
    }

    if (req.access.isExternalSupervisor) {
      // Strictly minimum permitted fields (PDF p.7: NO salary, bank, leave reasons, etc.)
      const rows = await query(
        `SELECT e.id, e.employee_id, r.name AS employee_name, r.avatar AS employee_avatar,
                e.site_id, e.site_name, e.work_date, e.mode, e.clock_in_at, e.clock_out_at,
                e.declared_hours, e.certified_hours, e.verification_status, e.certification_note
           FROM public.attendance_events e
           LEFT JOIN public.employee_roster r ON r.company_id = e.company_id AND r.id = e.employee_id
          WHERE e.company_id = $1
            AND ($2::date IS NULL OR e.work_date = $2::date)
          ORDER BY e.work_date DESC LIMIT 200`,
        [companyId, dateFilter]
      );
      const scoped = rows.rows.filter((ev) => canSupervisorAccess(req.access, ev.employee_id, ev.site_id));
      return res.json({ success: true, events: scoped });
    }

    // Employee sees own records only
    const rows = await query(
      `SELECT * FROM public.attendance_events
        WHERE company_id = $1 AND employee_id = $2
        ORDER BY work_date DESC, server_received_at DESC LIMIT 100`,
      [companyId, req.access.employeeId]
    );
    res.json({ success: true, events: rows.rows });
  })
);

// Update site mode (GPS / MANUAL), grace period, timezone, project/client code
attendanceV2Router.put(
  '/sites/:siteId/policy',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    const mode = String(b.attendanceMode || 'GPS').toUpperCase() === 'MANUAL' ? 'MANUAL' : 'GPS';
    const upd = await query(
      `UPDATE public.attendance_sites
          SET attendance_mode = $1,
              timezone = COALESCE($2, timezone),
              grace_period_minutes = COALESCE($3, grace_period_minutes),
              radius_m = COALESCE($4, radius_m),
              project_code = COALESCE($5, project_code),
              client_name = COALESCE($6, client_name),
              updated_at = NOW()
        WHERE id = $7 AND company_id = $8
        RETURNING *`,
      [
        mode,
        b.timezone || null,
        b.gracePeriodMinutes != null ? Number(b.gracePeriodMinutes) : null,
        b.radiusM != null ? Number(b.radiusM) : null,
        b.projectCode || null,
        b.clientName || null,
        req.params.siteId,
        req.access.companyId,
      ]
    );
    res.json({ success: true, site: upd.rows[0] });
  })
);

// Attendance correction requests (immutable raw GPS events)
attendanceV2Router.get(
  '/corrections',
  asyncHandler(async (req, res) => {
    const rows = req.access.isAdmin
      ? await query(
          `SELECT c.*, r.name AS employee_name
             FROM public.attendance_correction_requests c
             LEFT JOIN public.employee_roster r ON r.company_id = c.company_id AND r.id = c.employee_id
            WHERE c.company_id = $1 ORDER BY c.created_at DESC`,
          [req.access.companyId]
        )
      : await query(
          'SELECT * FROM public.attendance_correction_requests WHERE company_id = $1 AND employee_id = $2 ORDER BY created_at DESC',
          [req.access.companyId, req.access.employeeId]
        );
    res.json({ success: true, corrections: rows.rows });
  })
);

attendanceV2Router.post(
  '/corrections',
  asyncHandler(async (req, res) => {
    if (!req.access.employeeId) return res.status(403).json({ success: false, message: 'Employee access required.' });
    const b = req.body || {};
    if (!b.workDate || !b.reason) {
      return res.json({ success: false, message: 'Work date and reason are required.' });
    }
    const ins = await query(
      `INSERT INTO public.attendance_correction_requests
        (id, company_id, employee_id, attendance_event_id, site_id, work_date,
         requested_clock_in, requested_clock_out, requested_hours, reason, evidence_file_id)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING *`,
      [
        crypto.randomUUID(),
        req.access.companyId,
        req.access.employeeId,
        b.attendanceEventId || null,
        b.siteId || null,
        b.workDate,
        b.requestedClockIn || null,
        b.requestedClockOut || null,
        b.requestedHours != null ? Number(b.requestedHours) : null,
        String(b.reason).trim(),
        b.evidenceFileId || null,
      ]
    );
    res.json({ success: true, correction: ins.rows[0] });
  })
);

attendanceV2Router.post(
  '/corrections/:id/decide',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const { decision, note } = req.body || {};
    if (!['approved', 'rejected'].includes(decision)) {
      return res.json({ success: false, message: 'Decision must be approved or rejected.' });
    }
    const upd = await query(
      `UPDATE public.attendance_correction_requests
          SET status = $1, reviewed_by = $2, reviewed_at = NOW(), review_note = $3
        WHERE id = $4 AND company_id = $5 RETURNING *`,
      [decision, req.auth.userId, note || null, req.params.id, req.access.companyId]
    );
    if (upd.rows.length === 0) return res.json({ success: false, message: 'Not found.' });
    const cor = upd.rows[0];

    if (decision === 'approved' && cor.attendance_event_id) {
      await query(
        `UPDATE public.attendance_events
            SET approved_hours = COALESCE($1, approved_hours),
                verification_status = 'approved',
                approved_by = $2, approved_at = NOW(), approval_note = $3,
                revision = revision + 1, updated_at = NOW()
          WHERE id = $4 AND is_locked = FALSE`,
        [cor.requested_hours, req.auth.userId, note || cor.reason, cor.attendance_event_id]
      );
    }

    await logAudit({
      companyId: req.access.companyId,
      actorUserId: req.auth.userId,
      actorRole: req.access.role,
      entityType: 'attendance_correction',
      entityId: cor.id,
      action: `CORRECTION_${decision.toUpperCase()}`,
      newValue: { requestedHours: cor.requested_hours },
      reason: note || cor.reason,
    });
    res.json({ success: true, correction: cor });
  })
);

// First-day absence & exception intelligence (PDF p.10)
attendanceV2Router.get(
  '/exceptions/today',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const date = req.query.date || new Date().toISOString().slice(0, 10);
    const companyId = req.access.companyId;
    const [roster, events, leaves] = await Promise.all([
      query("SELECT id, name, department, role FROM public.employee_roster WHERE company_id = $1 AND status = 'Active'", [companyId]),
      query('SELECT employee_id, verification_status, flag_reasons, source FROM public.attendance_events WHERE company_id = $1 AND work_date = $2', [companyId, date]),
      query("SELECT employee_id, status FROM public.leave_requests WHERE company_id = $1 AND start_date <= $2 AND end_date >= $2 AND status IN ('approved','pending')", [companyId, date]),
    ]);

    const exceptions = [];
    for (const emp of roster.rows) {
      const ev = events.rows.find((e) => e.employee_id === emp.id);
      const lv = leaves.rows.find((l) => l.employee_id === emp.id);
      if (!ev) {
        if (lv?.status === 'approved') continue;
        exceptions.push({
          employeeId: emp.id,
          name: emp.name,
          department: emp.department,
          type: lv?.status === 'pending' ? 'PENDING_LEAVE' : 'POTENTIAL_ABSENCE',
          note: lv?.status === 'pending' ? 'Leave request awaiting HR approval' : 'No clock-in recorded after grace period (verify offline sync before treating as misconduct)',
        });
      } else if (ev.verification_status === 'needs_review') {
        exceptions.push({
          employeeId: emp.id,
          name: emp.name,
          department: emp.department,
          type: 'FLAGGED_EVENT',
          note: Array.isArray(ev.flag_reasons) ? ev.flag_reasons.join(', ') : 'Needs HR review',
        });
      }
    }
    res.json({ success: true, date, exceptions });
  })
);

// ---------------------------------------------------------------------------
// External Client Supervisor Management & Certification (PDF p.7)
// ---------------------------------------------------------------------------
export const supervisorRouter = Router();
supervisorRouter.use(requireAuth, requireMfa, attachAccessContext);

supervisorRouter.get(
  '/',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const rows = await query(
      `SELECT s.*, l.name AS site_name
         FROM public.external_supervisor_scopes s
         LEFT JOIN public.attendance_sites a ON a.id = s.site_id
         LEFT JOIN public.company_locations l ON l.id = a.location_id
        WHERE s.company_id = $1
        ORDER BY s.created_at DESC`,
      [req.access.companyId]
    );
    res.json({ success: true, supervisors: rows.rows });
  })
);

supervisorRouter.post(
  '/',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const { name, email, tempPassword, clientName, projectCode, siteId, assignedWorkerIds, validFrom, validTo } = req.body || {};
    const cleanEmail = String(email || '').trim().toLowerCase();
    if (!cleanEmail || !clientName) {
      return res.json({ success: false, message: 'Email and client name are required.' });
    }

    const generated = tempPassword && String(tempPassword).length >= 8
      ? String(tempPassword)
      : `Sup!${crypto.randomBytes(6).toString('base64url')}`;

    let user = await findUserByEmail(cleanEmail);
    const scope = await withTransaction(async (client) => {
      let userId = user?.id;
      if (!userId) {
        userId = crypto.randomUUID();
        const pwdHash = await hashPassword(generated);
        await client.query(
          `INSERT INTO auth.users (id, aud, role, email, encrypted_password, email_confirmed_at, raw_app_meta_data, raw_user_meta_data)
           VALUES ($1, 'authenticated', 'authenticated', $2, $3, NOW(), $4::jsonb, $5::jsonb)`,
          [
            userId,
            cleanEmail,
            pwdHash,
            JSON.stringify({ provider: 'email', externalSupervisor: true }),
            JSON.stringify({ full_name: name || cleanEmail }),
          ]
        );
        await client.query(
          `INSERT INTO public.profiles (id, full_name, is_onboarded) VALUES ($1, $2, TRUE) ON CONFLICT (id) DO NOTHING`,
          [userId, name || cleanEmail]
        );
      }

      const ins = await client.query(
        `INSERT INTO public.external_supervisor_scopes
          (id, company_id, user_id, supervisor_name, supervisor_email, client_name, project_code,
           site_id, assigned_worker_ids, valid_from, valid_to, is_active, created_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,$11,TRUE,$12) RETURNING *`,
        [
          crypto.randomUUID(),
          req.access.companyId,
          userId,
          name || cleanEmail,
          cleanEmail,
          clientName,
          projectCode || null,
          siteId || null,
          JSON.stringify(Array.isArray(assignedWorkerIds) ? assignedWorkerIds : []),
          validFrom || new Date().toISOString().slice(0, 10),
          validTo || null,
          req.auth.userId,
        ]
      );
      return ins.rows[0];
    });

    await logAudit({
      companyId: req.access.companyId,
      actorUserId: req.auth.userId,
      actorRole: req.access.role,
      entityType: 'external_supervisor',
      entityId: scope.id,
      action: 'SUPERVISOR_CREATED',
      newValue: { email: cleanEmail, clientName, siteId },
    });

    res.json({ success: true, supervisor: scope });
  })
);

supervisorRouter.post(
  '/:id/revoke',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const upd = await query(
      'UPDATE public.external_supervisor_scopes SET is_active = FALSE, updated_at = NOW() WHERE id = $1 AND company_id = $2 RETURNING user_id',
      [req.params.id, req.access.companyId]
    );
    if (upd.rows.length > 0) {
      await query('UPDATE public.user_sessions SET is_revoked = TRUE WHERE user_id = $1', [upd.rows[0].user_id]);
      await query('UPDATE auth.refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL', [
        upd.rows[0].user_id,
      ]);
    }
    res.json({ success: true });
  })
);

// Single or bulk certification (preserves declared vs certified hours - e.g. 10h declared vs 9h certified)
supervisorRouter.post(
  '/certify',
  requireSupervisorOrAdmin,
  asyncHandler(async (req, res) => {
    const items = Array.isArray(req.body?.items)
      ? req.body.items
      : [req.body];

    const results = [];
    for (const item of items) {
      const { attendanceEventId, decision, certifiedHours, note } = item || {};
      if (!attendanceEventId || !['approved', 'rejected', 'returned'].includes(decision)) {
        results.push({ attendanceEventId, ok: false, message: 'Invalid certification payload.' });
        continue;
      }

      const evRes = await query(
        'SELECT * FROM public.attendance_events WHERE id = $1 AND company_id = $2 LIMIT 1',
        [attendanceEventId, req.access.companyId]
      );
      if (evRes.rows.length === 0) {
        results.push({ attendanceEventId, ok: false, message: 'Event not found.' });
        continue;
      }
      const ev = evRes.rows[0];
      if (!canSupervisorAccess(req.access, ev.employee_id, ev.site_id)) {
        results.push({ attendanceEventId, ok: false, message: 'Out of supervisor scope.' });
        continue;
      }
      if (ev.is_locked) {
        results.push({ attendanceEventId, ok: false, message: 'Record is locked.' });
        continue;
      }

      const nextStatus = decision === 'approved' ? 'hr_pending' : decision;
      const certHrs = certifiedHours != null ? Number(certifiedHours) : ev.declared_hours;

      await query(
        `UPDATE public.attendance_events
            SET certified_hours = $1,
                certification_note = $2,
                certified_by = $3,
                certified_at = NOW(),
                verification_status = $4,
                revision = revision + 1,
                updated_at = NOW()
          WHERE id = $5`,
        [certHrs, note || null, req.auth.userId, nextStatus, ev.id]
      );

      await logAudit({
        companyId: req.access.companyId,
        actorUserId: req.auth.userId,
        actorRole: req.access.role,
        entityType: 'attendance_event',
        entityId: ev.id,
        action: `SUPERVISOR_${decision.toUpperCase()}`,
        oldValue: { declaredHours: ev.declared_hours },
        newValue: { certifiedHours: certHrs },
        reason: note || null,
      });

      results.push({ attendanceEventId, ok: true, status: nextStatus, declaredHours: ev.declared_hours, certifiedHours: certHrs });
    }

    res.json({ success: true, results });
  })
);
