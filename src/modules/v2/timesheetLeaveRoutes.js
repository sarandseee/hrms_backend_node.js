import { Router } from 'express';
import crypto from 'node:crypto';
import { query, withTransaction } from '../../db/pool.js';
import { asyncHandler } from '../../middleware/errors.js';
import { requireAuth, requireMfa } from '../../middleware/auth.js';
import { attachAccessContext, requireHrAdmin, requireSupervisorOrAdmin, logAudit } from './rbac.js';

// ============================================================================
// MONTHLY TIMESHEETS & LOCKING (PDF p.8)
// State transitions: draft -> submitted -> supervisor_certified -> hr_approved -> payroll_locked
// ============================================================================
export const timesheetRouter = Router();
timesheetRouter.use(requireAuth, requireMfa, attachAccessContext);

timesheetRouter.get(
  '/',
  asyncHandler(async (req, res) => {
    const period = req.query.period ? String(req.query.period) : null;
    if (req.access.isAdmin) {
      const rows = await query(
        `SELECT t.*, r.name AS employee_name, r.department
           FROM public.monthly_timesheets t
           LEFT JOIN public.employee_roster r ON r.company_id = t.company_id AND r.id = t.employee_id
          WHERE t.company_id = $1 AND ($2::text IS NULL OR t.period_month = $2)
          ORDER BY t.period_month DESC, t.employee_id ASC`,
        [req.access.companyId, period]
      );
      return res.json({ success: true, timesheets: rows.rows });
    }
    if (req.access.isExternalSupervisor) {
      return res.status(403).json({ success: false, message: 'Use supervisor attendance endpoints.' });
    }
    const rows = await query(
      `SELECT * FROM public.monthly_timesheets
        WHERE company_id = $1 AND employee_id = $2
        ORDER BY period_month DESC`,
      [req.access.companyId, req.access.employeeId]
    );
    res.json({ success: true, timesheets: rows.rows });
  })
);

// Generate/refresh monthly timesheets from authoritative attendance_events + leave_requests
timesheetRouter.post(
  '/generate',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const period = String(req.body?.periodMonth || new Date().toISOString().slice(0, 7));
    if (!/^\d{4}-\d{2}$/.test(period)) {
      return res.json({ success: false, message: 'periodMonth must be YYYY-MM.' });
    }
    const companyId = req.access.companyId;
    const start = `${period}-01`;
    const endDateObj = new Date(Number(period.slice(0, 4)), Number(period.slice(5, 7)), 0);
    const end = `${period}-${String(endDateObj.getDate()).padStart(2, '0')}`;

    const [roster, events, leaves] = await Promise.all([
      query('SELECT id FROM public.employee_roster WHERE company_id = $1', [companyId]),
      query(
        `SELECT * FROM public.attendance_events
          WHERE company_id = $1 AND work_date >= $2::date AND work_date <= $3::date`,
        [companyId, start, end]
      ),
      query(
        `SELECT employee_id, COALESCE(SUM(total_days), 0)::numeric AS days
           FROM public.leave_requests
          WHERE company_id = $1 AND status = 'approved'
            AND start_date >= $2::date AND start_date <= $3::date
          GROUP BY employee_id`,
        [companyId, start, end]
      ),
    ]);

    const leaveMap = new Map(leaves.rows.map((l) => [l.employee_id, Number(l.days)]));
    const empIds = [...new Set(['EMP-001', ...roster.rows.map((r) => r.id)])];
    const generated = [];

    for (const empId of empIds) {
      const myEvents = events.rows.filter((e) => e.employee_id === empId);
      let declared = 0;
      let certified = 0;
      let approved = 0;
      let normal = 0;
      let ot = 0;
      let exceptions = 0;
      const bySite = {};

      for (const ev of myEvents) {
        const dHrs = Number(ev.declared_hours || 0);
        const cHrs = ev.certified_hours != null ? Number(ev.certified_hours) : dHrs;
        const aHrs = ev.approved_hours != null ? Number(ev.approved_hours) : cHrs;
        declared += dHrs;
        certified += cHrs;
        approved += aHrs;

        const dayNormal = Math.min(8, aHrs);
        const dayOt = Math.max(0, aHrs - 8); // NO truncation (PDF p.11: record 100/200 actual OT hours)
        normal += dayNormal;
        ot += dayOt;
        if (ev.verification_status === 'needs_review') exceptions++;

        const sName = ev.site_name || 'Headquarters';
        bySite[sName] = Number(((bySite[sName] || 0) + aHrs).toFixed(2));
      }

      const siteBreakdown = Object.entries(bySite).map(([site, hours]) => ({ site, hours }));
      const leaveDays = leaveMap.get(empId) || 0;

      const up = await query(
        `INSERT INTO public.monthly_timesheets
          (id, company_id, employee_id, period_month, total_normal_hours, total_ot_hours,
           total_leave_days, total_declared_hours, total_certified_hours, total_approved_hours,
           site_breakdown, exceptions_count, status)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12,'draft')
         ON CONFLICT (company_id, employee_id, period_month) DO UPDATE SET
           total_normal_hours = CASE WHEN monthly_timesheets.status = 'payroll_locked' THEN monthly_timesheets.total_normal_hours ELSE EXCLUDED.total_normal_hours END,
           total_ot_hours = CASE WHEN monthly_timesheets.status = 'payroll_locked' THEN monthly_timesheets.total_ot_hours ELSE EXCLUDED.total_ot_hours END,
           total_leave_days = CASE WHEN monthly_timesheets.status = 'payroll_locked' THEN monthly_timesheets.total_leave_days ELSE EXCLUDED.total_leave_days END,
           total_declared_hours = CASE WHEN monthly_timesheets.status = 'payroll_locked' THEN monthly_timesheets.total_declared_hours ELSE EXCLUDED.total_declared_hours END,
           total_certified_hours = CASE WHEN monthly_timesheets.status = 'payroll_locked' THEN monthly_timesheets.total_certified_hours ELSE EXCLUDED.total_certified_hours END,
           total_approved_hours = CASE WHEN monthly_timesheets.status = 'payroll_locked' THEN monthly_timesheets.total_approved_hours ELSE EXCLUDED.total_approved_hours END,
           site_breakdown = CASE WHEN monthly_timesheets.status = 'payroll_locked' THEN monthly_timesheets.site_breakdown ELSE EXCLUDED.site_breakdown END,
           exceptions_count = CASE WHEN monthly_timesheets.status = 'payroll_locked' THEN monthly_timesheets.exceptions_count ELSE EXCLUDED.exceptions_count END,
           updated_at = NOW()
         RETURNING *`,
        [
          crypto.randomUUID(),
          companyId,
          empId,
          period,
          Number(normal.toFixed(2)),
          Number(ot.toFixed(2)),
          leaveDays,
          Number(declared.toFixed(2)),
          Number(certified.toFixed(2)),
          Number(approved.toFixed(2)),
          JSON.stringify(siteBreakdown),
          exceptions,
        ]
      );
      generated.push(up.rows[0]);
    }

    res.json({ success: true, period, timesheets: generated });
  })
);

// Valid state transitions enforced strictly server-side
timesheetRouter.post(
  '/:id/transition',
  asyncHandler(async (req, res) => {
    const { action, reason } = req.body || {};
    const tRes = await query(
      'SELECT * FROM public.monthly_timesheets WHERE id = $1 AND company_id = $2 LIMIT 1',
      [req.params.id, req.access.companyId]
    );
    if (tRes.rows.length === 0) return res.json({ success: false, message: 'Timesheet not found.' });
    const ts = tRes.rows[0];

    let nextStatus = null;
    if (action === 'submit') {
      if (!req.access.isAdmin && ts.employee_id !== req.access.employeeId) {
        return res.status(403).json({ success: false, message: 'You can only submit your own timesheet.' });
      }
      if (!['draft', 'returned'].includes(ts.status)) {
        return res.json({ success: false, message: `Cannot submit from status "${ts.status}".` });
      }
      nextStatus = 'submitted';
    } else if (action === 'certify') {
      if (!req.access.isAdmin && !req.access.isExternalSupervisor) {
        return res.status(403).json({ success: false, message: 'Supervisor or HR required.' });
      }
      if (ts.status !== 'submitted') return res.json({ success: false, message: 'Must be submitted first.' });
      nextStatus = 'supervisor_certified';
    } else if (action === 'approve') {
      if (!req.access.isAdmin) return res.status(403).json({ success: false, message: 'HR required.' });
      if (!['submitted', 'supervisor_certified'].includes(ts.status)) {
        return res.json({ success: false, message: `Cannot approve from status "${ts.status}".` });
      }
      nextStatus = 'hr_approved';
    } else if (action === 'return') {
      if (!req.access.isAdmin && !req.access.isExternalSupervisor) {
        return res.status(403).json({ success: false, message: 'Not authorised.' });
      }
      if (ts.status === 'payroll_locked') return res.json({ success: false, message: 'Locked timesheet cannot be returned.' });
      nextStatus = 'returned';
    } else if (action === 'lock') {
      if (!req.access.isAdmin) return res.status(403).json({ success: false, message: 'HR required.' });
      if (ts.status !== 'hr_approved') return res.json({ success: false, message: 'Must be HR approved before locking.' });
      nextStatus = 'payroll_locked';
    } else {
      return res.json({ success: false, message: 'Invalid action.' });
    }

    const upd = await query(
      `UPDATE public.monthly_timesheets
          SET status = $1,
              submitted_at = CASE WHEN $1 = 'submitted' THEN NOW() ELSE submitted_at END,
              certified_by = CASE WHEN $1 = 'supervisor_certified' THEN $2 ELSE certified_by END,
              certified_at = CASE WHEN $1 = 'supervisor_certified' THEN NOW() ELSE certified_at END,
              approved_by = CASE WHEN $1 = 'hr_approved' THEN $2 ELSE approved_by END,
              approved_at = CASE WHEN $1 = 'hr_approved' THEN NOW() ELSE approved_at END,
              locked_by = CASE WHEN $1 = 'payroll_locked' THEN $2 ELSE locked_by END,
              locked_at = CASE WHEN $1 = 'payroll_locked' THEN NOW() ELSE locked_at END,
              return_reason = CASE WHEN $1 = 'returned' THEN $3 ELSE return_reason END,
              updated_at = NOW()
        WHERE id = $4 RETURNING *`,
      [nextStatus, req.auth.userId, reason || null, ts.id]
    );

    if (nextStatus === 'payroll_locked') {
      // Lock underlying attendance events for this employee & month
      await query(
        `UPDATE public.attendance_events
            SET is_locked = TRUE, verification_status = 'locked'
          WHERE company_id = $1 AND employee_id = $2
            AND to_char(work_date, 'YYYY-MM') = $3`,
        [req.access.companyId, ts.employee_id, ts.period_month]
      );
      // Record Paynote exchange payload
      await query(
        `INSERT INTO public.paynote_sync_log (id, company_id, source_type, source_id, revision, payload, status)
         VALUES ($1,$2,'timesheet',$3,$4,$5::jsonb,'pending')`,
        [
          crypto.randomUUID(),
          req.access.companyId,
          ts.id,
          ts.version,
          JSON.stringify({
            employeeId: ts.employee_id,
            period: ts.period_month,
            normalHours: Number(ts.total_normal_hours),
            otHours: Number(ts.total_ot_hours),
            siteBreakdown: ts.site_breakdown,
          }),
        ]
      );
    }

    await logAudit({
      companyId: req.access.companyId,
      actorUserId: req.auth.userId,
      actorRole: req.access.role,
      entityType: 'monthly_timesheet',
      entityId: ts.id,
      action: `TIMESHEET_${nextStatus.toUpperCase()}`,
      oldValue: { status: ts.status },
      newValue: { status: nextStatus },
      reason: reason || null,
    });

    res.json({ success: true, timesheet: upd.rows[0] });
  })
);

// Controlled post-lock amendment (never silently overwrites prior approved totals - PDF p.8)
timesheetRouter.post(
  '/:id/amend',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const { totalNormalHours, totalOtHours, reason } = req.body || {};
    if (!String(reason || '').trim()) {
      return res.json({ success: false, message: 'A reason is mandatory for post-lock amendments.' });
    }
    const tRes = await query(
      'SELECT * FROM public.monthly_timesheets WHERE id = $1 AND company_id = $2 LIMIT 1',
      [req.params.id, req.access.companyId]
    );
    if (tRes.rows.length === 0) return res.json({ success: false, message: 'Timesheet not found.' });
    const ts = tRes.rows[0];
    const nextVersion = Number(ts.version || 1) + 1;

    const oldTotals = { normalHours: Number(ts.total_normal_hours), otHours: Number(ts.total_ot_hours) };
    const newTotals = {
      normalHours: totalNormalHours != null ? Number(totalNormalHours) : oldTotals.normalHours,
      otHours: totalOtHours != null ? Number(totalOtHours) : oldTotals.otHours,
    };

    const updated = await withTransaction(async (client) => {
      await client.query(
        `INSERT INTO public.timesheet_amendments (id, company_id, timesheet_id, old_totals, new_totals, reason, amended_by, version)
         VALUES ($1,$2,$3,$4::jsonb,$5::jsonb,$6,$7,$8)`,
        [crypto.randomUUID(), ts.company_id, ts.id, JSON.stringify(oldTotals), JSON.stringify(newTotals), reason, req.auth.userId, nextVersion]
      );
      const u = await client.query(
        `UPDATE public.monthly_timesheets
            SET total_normal_hours = $1, total_ot_hours = $2,
                total_approved_hours = $1 + $2, version = $3, updated_at = NOW()
          WHERE id = $4 RETURNING *`,
        [newTotals.normalHours, newTotals.otHours, nextVersion, ts.id]
      );
      await client.query(
        `INSERT INTO public.paynote_sync_log (id, company_id, source_type, source_id, revision, payload, status)
         VALUES ($1,$2,'correction',$3,$4,$5::jsonb,'pending')`,
        [crypto.randomUUID(), ts.company_id, ts.id, nextVersion, JSON.stringify({ oldTotals, newTotals, reason })]
      );
      return u.rows[0];
    });

    res.json({ success: true, timesheet: updated });
  })
);

// ============================================================================
// LEAVE ENTITLEMENT & EMERGENCY LEAVE (PDF p.9, p.10)
// ============================================================================
export const leaveRouter = Router();
leaveRouter.use(requireAuth, requireMfa, attachAccessContext);

async function ensureAnnualBalance(client, companyId, employeeId, year) {
  const existing = await client.query(
    `SELECT * FROM public.employee_leave_balances
      WHERE company_id = $1 AND employee_id = $2 AND year = $3 AND leave_type = 'annual' LIMIT 1`,
    [companyId, employeeId, year]
  );
  if (existing.rows.length > 0) return existing.rows[0];

  const pol = await client.query(
    `SELECT annual_days FROM public.leave_policies
      WHERE company_id = $1 AND leave_type = 'annual' ORDER BY category = 'default' DESC LIMIT 1`,
    [companyId]
  );
  const ent = pol.rows[0]?.annual_days ?? 14;
  const ins = await client.query(
    `INSERT INTO public.employee_leave_balances (id, company_id, employee_id, year, leave_type, entitlement_days, taken_days, pending_days)
     VALUES ($1,$2,$3,$4,'annual',$5,0,0) RETURNING *`,
    [crypto.randomUUID(), companyId, employeeId, year, ent]
  );
  return ins.rows[0];
}

leaveRouter.get(
  '/policies',
  asyncHandler(async (req, res) => {
    const rows = await query(
      'SELECT * FROM public.leave_policies WHERE company_id = $1 ORDER BY category ASC, leave_type ASC',
      [req.access.companyId]
    );
    res.json({ success: true, policies: rows.rows });
  })
);

leaveRouter.post(
  '/policies',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const { category = 'default', leaveType = 'annual', annualDays = 14, isStatutoryMin = false } = req.body || {};
    const ins = await query(
      `INSERT INTO public.leave_policies (id, company_id, category, leave_type, annual_days, is_statutory_min)
       VALUES ($1,$2,$3,$4,$5,$6)
       ON CONFLICT (company_id, category, leave_type) DO UPDATE SET annual_days = EXCLUDED.annual_days, is_statutory_min = EXCLUDED.is_statutory_min
       RETURNING *`,
      [crypto.randomUUID(), req.access.companyId, category, leaveType, Number(annualDays), Boolean(isStatutoryMin)]
    );
    res.json({ success: true, policy: ins.rows[0] });
  })
);

leaveRouter.get(
  '/balances',
  asyncHandler(async (req, res) => {
    if (req.access.isExternalSupervisor) return res.status(403).json({ success: false, message: 'Not authorised.' });
    const year = Number(req.query.year || new Date().getFullYear());
    const empId = req.access.isAdmin && req.query.employeeId ? String(req.query.employeeId) : req.access.employeeId;

    const rows = req.access.isAdmin && !req.query.employeeId
      ? await query(
          `SELECT b.*, (b.entitlement_days - b.taken_days - b.pending_days) AS available_days, r.name AS employee_name
             FROM public.employee_leave_balances b
             LEFT JOIN public.employee_roster r ON r.company_id = b.company_id AND r.id = b.employee_id
            WHERE b.company_id = $1 AND b.year = $2
            ORDER BY b.employee_id ASC`,
          [req.access.companyId, year]
        )
      : await query(
          `SELECT b.*, (b.entitlement_days - b.taken_days - b.pending_days) AS available_days
             FROM public.employee_leave_balances b
            WHERE b.company_id = $1 AND b.employee_id = $2 AND b.year = $3`,
          [req.access.companyId, empId, year]
        );
    res.json({ success: true, year, balances: rows.rows });
  })
);

leaveRouter.post(
  '/balances',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const { employeeId, year = new Date().getFullYear(), leaveType = 'annual', entitlementDays = 14 } = req.body || {};
    const up = await query(
      `INSERT INTO public.employee_leave_balances (id, company_id, employee_id, year, leave_type, entitlement_days)
       VALUES ($1,$2,$3,$4,$5,$6)
       ON CONFLICT (company_id, employee_id, year, leave_type) DO UPDATE SET entitlement_days = EXCLUDED.entitlement_days, updated_at = NOW()
       RETURNING *`,
      [crypto.randomUUID(), req.access.companyId, employeeId, Number(year), leaveType, Number(entitlementDays)]
    );
    res.json({ success: true, balance: up.rows[0] });
  })
);

leaveRouter.get(
  '/requests',
  asyncHandler(async (req, res) => {
    if (req.access.isExternalSupervisor) return res.status(403).json({ success: false, message: 'Not authorised.' });
    const rows = req.access.isAdmin
      ? await query(
          `SELECT l.*, r.name AS employee_name
             FROM public.leave_requests l
             LEFT JOIN public.employee_roster r ON r.company_id = l.company_id AND r.id = l.employee_id
            WHERE l.company_id = $1 ORDER BY l.created_at DESC`,
          [req.access.companyId]
        )
      : await query(
          'SELECT * FROM public.leave_requests WHERE company_id = $1 AND employee_id = $2 ORDER BY created_at DESC',
          [req.access.companyId, req.access.employeeId]
        );
    res.json({ success: true, requests: rows.rows });
  })
);

// Apply for Normal or Emergency leave (emergency has NO fixed limit - PDF p.9)
leaveRouter.post(
  '/requests',
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    const empId = req.access.isAdmin && b.employeeId ? b.employeeId : req.access.employeeId;
    if (!empId) return res.status(403).json({ success: false, message: 'No employee linked.' });

    const { leaveType = 'annual', isEmergency = false, startDate, endDate, totalDays, reason, evidenceFileId } = b;
    if (!startDate || !endDate) return res.json({ success: false, message: 'Start and end dates are required.' });

    const calcDays =
      totalDays != null
        ? Number(totalDays)
        : Math.max(1, Math.round((new Date(endDate) - new Date(startDate)) / 86400000) + 1);

    // Overlap check
    const ov = await query(
      `SELECT id FROM public.leave_requests
        WHERE company_id = $1 AND employee_id = $2
          AND status IN ('pending', 'approved')
          AND start_date <= $4::date AND end_date >= $3::date
        LIMIT 1`,
      [req.access.companyId, empId, startDate, endDate]
    );
    if (ov.rows.length > 0) {
      return res.json({ success: false, message: 'You already have a pending or approved leave overlapping these dates.' });
    }

    const ins = await query(
      `INSERT INTO public.leave_requests
        (id, company_id, employee_id, leave_type, is_emergency, start_date, end_date, total_days, reason, evidence_file_id, status)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'pending') RETURNING *`,
      [
        crypto.randomUUID(),
        req.access.companyId,
        empId,
        isEmergency ? 'emergency' : leaveType,
        Boolean(isEmergency),
        startDate,
        endDate,
        calcDays,
        reason || null,
        evidenceFileId || null,
      ]
    );
    res.json({ success: true, request: ins.rows[0] });
  })
);

// HR approves/rejects leave.
// Emergency rule (PDF p.9): 20 approved days with 10 annual available -> deduct 10, balance 0, excess 10 pending_hr!
leaveRouter.post(
  '/requests/:id/decide',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const { decision, excessTreatment, note } = req.body || {};
    if (!['approved', 'rejected', 'cancelled'].includes(decision)) {
      return res.json({ success: false, message: 'Decision must be approved, rejected, or cancelled.' });
    }

    const result = await withTransaction(async (client) => {
      const rRes = await client.query(
        'SELECT * FROM public.leave_requests WHERE id = $1 AND company_id = $2 FOR UPDATE',
        [req.params.id, req.access.companyId]
      );
      if (rRes.rows.length === 0) return { error: 'Leave request not found.' };
      const lr = rRes.rows[0];
      const year = new Date(lr.start_date).getFullYear();

      // Cancellation restores exact previously deducted amount (PDF p.10)
      if (decision === 'cancelled' && lr.status === 'approved') {
        if (Number(lr.annual_deducted_days) > 0) {
          await client.query(
            `UPDATE public.employee_leave_balances
                SET taken_days = GREATEST(0, taken_days - $1), updated_at = NOW()
              WHERE company_id = $2 AND employee_id = $3 AND year = $4 AND leave_type = 'annual'`,
            [lr.annual_deducted_days, lr.company_id, lr.employee_id, year]
          );
        }
        const upd = await client.query(
          "UPDATE public.leave_requests SET status = 'cancelled', reviewed_by = $1, reviewed_at = NOW(), review_note = $2, updated_at = NOW() WHERE id = $3 RETURNING *",
          [req.auth.userId, note || null, lr.id]
        );
        return { request: upd.rows[0] };
      }

      if (decision === 'rejected') {
        const upd = await client.query(
          "UPDATE public.leave_requests SET status = 'rejected', reviewed_by = $1, reviewed_at = NOW(), review_note = $2, updated_at = NOW() WHERE id = $3 RETURNING *",
          [req.auth.userId, note || null, lr.id]
        );
        return { request: upd.rows[0] };
      }

      // Already approved: allow HR to classify excess paid/unpaid
      if (lr.status === 'approved' && excessTreatment && ['paid', 'unpaid'].includes(excessTreatment)) {
        const upd = await client.query(
          'UPDATE public.leave_requests SET excess_treatment = $1, reviewed_by = $2, reviewed_at = NOW(), updated_at = NOW() WHERE id = $3 RETURNING *',
          [excessTreatment, req.auth.userId, lr.id]
        );
        return { request: upd.rows[0] };
      }

      if (lr.status !== 'pending') return { error: `Request is already ${lr.status}.` };

      let annualDeducted = 0;
      let excessDays = 0;
      let excessState = 'none';

      if (lr.is_emergency || lr.leave_type === 'annual') {
        const bal = await ensureAnnualBalance(client, lr.company_id, lr.employee_id, year);
        const available = Math.max(0, Number(bal.entitlement_days) - Number(bal.taken_days));
        if (!lr.is_emergency && Number(lr.total_days) > available) {
          return { error: `Insufficient annual leave balance (${available} day(s) available).` };
        }
        annualDeducted = Math.min(available, Number(lr.total_days));
        excessDays = Math.max(0, Number(lr.total_days) - annualDeducted);
        excessState = excessDays > 0 ? (excessTreatment === 'paid' || excessTreatment === 'unpaid' ? excessTreatment : 'pending_hr') : 'none';

        await client.query(
          `UPDATE public.employee_leave_balances
              SET taken_days = taken_days + $1, updated_at = NOW()
            WHERE id = $2`,
          [annualDeducted, bal.id]
        );
      }

      const upd = await client.query(
        `UPDATE public.leave_requests
            SET status = 'approved',
                annual_deducted_days = $1,
                excess_days = $2,
                excess_treatment = $3,
                reviewed_by = $4,
                reviewed_at = NOW(),
                review_note = $5,
                updated_at = NOW()
          WHERE id = $6 RETURNING *`,
        [annualDeducted, excessDays, excessState, req.auth.userId, note || null, lr.id]
      );
      return { request: upd.rows[0] };
    });

    if (result.error) return res.json({ success: false, message: result.error });

    await logAudit({
      companyId: req.access.companyId,
      actorUserId: req.auth.userId,
      actorRole: req.access.role,
      entityType: 'leave_request',
      entityId: result.request.id,
      action: `LEAVE_${result.request.status.toUpperCase()}`,
      newValue: {
        annualDeducted: result.request.annual_deducted_days,
        excessDays: result.request.excess_days,
        excessTreatment: result.request.excess_treatment,
      },
      reason: note || null,
    });

    res.json({ success: true, request: result.request });
  })
);
