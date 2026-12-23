import { Router } from 'express';
import crypto from 'node:crypto';
import { query, withTransaction } from '../../db/pool.js';
import { asyncHandler } from '../../middleware/errors.js';
import { requireAuth, requireMfa } from '../../middleware/auth.js';
import { attachAccessContext, requireHrAdmin, logAudit } from './rbac.js';

// ============================================================================
// PAYROLL AUTOMATION, OVERRIDES & PARTIAL PAYMENTS (PDF p.12, p.13)
// ============================================================================
export const payrollRouter = Router();
payrollRouter.use(requireAuth, requireMfa, attachAccessContext);

// External supervisors NEVER have access to payroll/payslips (PDF p.7, p.12)
payrollRouter.use((req, res, next) => {
  if (req.access?.isExternalSupervisor) {
    return res.status(403).json({ success: false, message: 'External supervisors cannot access payroll data.' });
  }
  return next();
});

payrollRouter.get(
  '/runs',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const runs = await query(
      'SELECT * FROM public.payroll_runs WHERE company_id = $1 ORDER BY period_month DESC',
      [req.access.companyId]
    );
    res.json({ success: true, runs: runs.rows });
  })
);

payrollRouter.get(
  '/items',
  asyncHandler(async (req, res) => {
    const period = req.query.period ? String(req.query.period) : null;
    if (req.access.isAdmin) {
      const rows = await query(
        `SELECT p.*, r.name AS employee_name, r.department
           FROM public.payroll_items p
           LEFT JOIN public.employee_roster r ON r.company_id = p.company_id AND r.id = p.employee_id
          WHERE p.company_id = $1 AND ($2::text IS NULL OR p.period_month = $2)
          ORDER BY p.period_month DESC, p.employee_id ASC`,
        [req.access.companyId, period]
      );
      return res.json({ success: true, items: rows.rows });
    }

    // Employee mobile view (PDF p.12, p.13):
    // Only own released payslips; partial payments hide full breakdown until fully paid
    const rows = await query(
      `SELECT id, period_month, payment_status, paid_amount, outstanding_balance,
              payslip_released, payslip_released_at, payslip_file_id,
              CASE WHEN payment_status = 'paid' AND payslip_released = TRUE THEN basic_salary ELSE NULL END AS basic_salary,
              CASE WHEN payment_status = 'paid' AND payslip_released = TRUE THEN ot_pay ELSE NULL END AS ot_pay,
              CASE WHEN payment_status = 'paid' AND payslip_released = TRUE THEN allowances ELSE NULL END AS allowances,
              CASE WHEN payment_status = 'paid' AND payslip_released = TRUE THEN employee_deductions ELSE NULL END AS employee_deductions,
              CASE WHEN payment_status = 'paid' AND payslip_released = TRUE THEN net_payable ELSE NULL END AS net_payable
         FROM public.payroll_items
        WHERE company_id = $1 AND employee_id = $2 AND (payslip_released = TRUE OR paid_amount > 0)
        ORDER BY period_month DESC`,
      [req.access.companyId, req.access.employeeId]
    );
    res.json({ success: true, items: rows.rows });
  })
);

// Calculate payroll run server-side from employee_details + approved timesheets + unpaid leave + claims
payrollRouter.post(
  '/runs/calculate',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const period = String(req.body?.periodMonth || new Date().toISOString().slice(0, 7));
    if (!/^\d{4}-\d{2}$/.test(period)) {
      return res.json({ success: false, message: 'periodMonth must be YYYY-MM.' });
    }
    const companyId = req.access.companyId;

    const result = await withTransaction(async (client) => {
      const runUp = await client.query(
        `INSERT INTO public.payroll_runs (id, company_id, period_month, status, created_by)
         VALUES ($1,$2,$3,'calculated',$4)
         ON CONFLICT (company_id, period_month) DO UPDATE SET status = CASE WHEN payroll_runs.status = 'locked' THEN 'locked' ELSE 'calculated' END, updated_at = NOW()
         RETURNING *`,
        [crypto.randomUUID(), companyId, period, req.auth.userId]
      );
      const run = runUp.rows[0];
      if (run.status === 'locked') return { error: 'Payroll run for this period is locked.' };

      const [roster, details, timesheets, unpaidLeaves, approvedClaims] = await Promise.all([
        client.query('SELECT id FROM public.employee_roster WHERE company_id = $1', [companyId]),
        client.query('SELECT employee_id, basic_salary FROM public.employee_details WHERE company_id = $1', [companyId]),
        client.query('SELECT * FROM public.monthly_timesheets WHERE company_id = $1 AND period_month = $2', [companyId, period]),
        client.query(
          `SELECT employee_id, COALESCE(SUM(excess_days), 0)::numeric AS days
             FROM public.leave_requests
            WHERE company_id = $1 AND status = 'approved' AND excess_treatment = 'unpaid'
              AND to_char(start_date, 'YYYY-MM') = $2
            GROUP BY employee_id`,
          [companyId, period]
        ),
        client.query(
          `SELECT employee_id, COALESCE(SUM(amount), 0)::numeric AS amt
             FROM public.expense_claims
            WHERE company_id = $1 AND status = 'approved' AND to_char(claim_date, 'YYYY-MM') = $2
            GROUP BY employee_id`,
          [companyId, period]
        ),
      ]);

      const salMap = new Map(details.rows.map((d) => [d.employee_id, Number(String(d.basic_salary || 0).replace(/[^0-9.]/g, ''))]));
      const tsMap = new Map(timesheets.rows.map((t) => [t.employee_id, t]));
      const ulMap = new Map(unpaidLeaves.rows.map((u) => [u.employee_id, Number(u.days)]));
      const clMap = new Map(approvedClaims.rows.map((c) => [c.employee_id, Number(c.amt)]));

      const empIds = [...new Set(['EMP-001', ...roster.rows.map((r) => r.id)])];
      const items = [];

      for (const empId of empIds) {
        const basic = salMap.get(empId) || 0;
        const ts = tsMap.get(empId);
        const normalHrs = Number(ts?.total_normal_hours || 0);
        const otHrs = Number(ts?.total_ot_hours || 0);
        const hourlyRate = basic > 0 ? basic / 173.33 : 0;
        const otPay = Number((otHrs * hourlyRate * 1.5).toFixed(2));
        const unpaidDays = ulMap.get(empId) || 0;
        const unpaidDed = Number(((basic / 22) * unpaidDays).toFixed(2));
        const reimb = clMap.get(empId) || 0;
        const employerCpf = Number((basic * 0.17).toFixed(2));
        const employerSdl = Number((basic * 0.0025).toFixed(2));
        const calcNet = Math.max(0, Number((basic + otPay + reimb - unpaidDed).toFixed(2)));

        const itemUp = await client.query(
          `INSERT INTO public.payroll_items
            (id, company_id, payroll_run_id, employee_id, period_month, basic_salary, normal_hours, ot_hours,
             ot_pay, unpaid_leave_days, unpaid_leave_deduction, reimbursements, employer_cpf, employer_sdl,
             calculated_net, net_payable, outstanding_balance, payment_status)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$15,$15,'unpaid')
           ON CONFLICT (payroll_run_id, employee_id) DO UPDATE SET
             basic_salary = EXCLUDED.basic_salary,
             normal_hours = EXCLUDED.normal_hours,
             ot_hours = EXCLUDED.ot_hours,
             ot_pay = EXCLUDED.ot_pay,
             unpaid_leave_days = EXCLUDED.unpaid_leave_days,
             unpaid_leave_deduction = EXCLUDED.unpaid_leave_deduction,
             reimbursements = EXCLUDED.reimbursements,
             employer_cpf = EXCLUDED.employer_cpf,
             employer_sdl = EXCLUDED.employer_sdl,
             calculated_net = EXCLUDED.calculated_net,
             net_payable = COALESCE(payroll_items.override_amount, EXCLUDED.calculated_net),
             outstanding_balance = GREATEST(0, COALESCE(payroll_items.override_amount, EXCLUDED.calculated_net) - payroll_items.paid_amount),
             updated_at = NOW()
           RETURNING *`,
          [
            crypto.randomUUID(),
            companyId,
            run.id,
            empId,
            period,
            basic,
            normalHrs,
            otHrs,
            otPay,
            unpaidDays,
            unpaidDed,
            reimb,
            employerCpf,
            employerSdl,
            calcNet,
          ]
        );
        items.push(itemUp.rows[0]);
      }
      return { run, items };
    });

    if (result.error) return res.json({ success: false, message: result.error });
    res.json({ success: true, ...result });
  })
);

// Audited manual override before release (PDF p.12: retain calculated + revised + reason + actor)
payrollRouter.post(
  '/items/:id/override',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const { overrideAmount, reason } = req.body || {};
    if (overrideAmount == null || !String(reason || '').trim()) {
      return res.json({ success: false, message: 'Override amount and reason are required.' });
    }
    const curRes = await query(
      'SELECT * FROM public.payroll_items WHERE id = $1 AND company_id = $2 LIMIT 1',
      [req.params.id, req.access.companyId]
    );
    if (curRes.rows.length === 0) return res.json({ success: false, message: 'Payroll item not found.' });
    const cur = curRes.rows[0];
    const nextNet = Math.max(0, Number(overrideAmount));
    const nextOut = Math.max(0, nextNet - Number(cur.paid_amount || 0));

    const upd = await query(
      `UPDATE public.payroll_items
          SET override_amount = $1, override_reason = $2, override_by = $3, override_at = NOW(),
              net_payable = $1, outstanding_balance = $4,
              payment_status = CASE WHEN paid_amount >= $1 THEN 'paid' WHEN paid_amount > 0 THEN 'partial' ELSE 'unpaid' END,
              updated_at = NOW()
        WHERE id = $5 RETURNING *`,
      [nextNet, String(reason).trim(), req.auth.userId, nextOut, cur.id]
    );

    await logAudit({
      companyId: req.access.companyId,
      actorUserId: req.auth.userId,
      actorRole: req.access.role,
      entityType: 'payroll_item',
      entityId: cur.id,
      action: 'PAYROLL_MANUAL_OVERRIDE',
      oldValue: { calculatedNet: Number(cur.calculated_net), netPayable: Number(cur.net_payable) },
      newValue: { overrideAmount: nextNet },
      reason,
    });

    res.json({ success: true, item: upd.rows[0] });
  })
);

// Record partial or full salary payment (PDF p.13: 1500/2000 = partial, 500 outstanding)
payrollRouter.post(
  '/items/:id/payments',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const { amount, paymentDate, paymentReference, notes } = req.body || {};
    const payAmt = Number(amount);
    if (!payAmt || payAmt <= 0) {
      return res.json({ success: false, message: 'Payment amount must be greater than zero.' });
    }

    const result = await withTransaction(async (client) => {
      const iRes = await client.query(
        'SELECT * FROM public.payroll_items WHERE id = $1 AND company_id = $2 FOR UPDATE',
        [req.params.id, req.access.companyId]
      );
      if (iRes.rows.length === 0) return { error: 'Payroll item not found.' };
      const item = iRes.rows[0];
      const newPaid = Number((Number(item.paid_amount) + payAmt).toFixed(2));
      if (newPaid > Number(item.net_payable) + 0.01) {
        return { error: `Overpayment blocked. Outstanding balance is ${item.outstanding_balance}.` };
      }

      const outstanding = Math.max(0, Number((Number(item.net_payable) - newPaid).toFixed(2)));
      const nextStatus = outstanding <= 0.01 ? 'paid' : 'partial';

      await client.query(
        `INSERT INTO public.payroll_payments (id, company_id, payroll_item_id, amount, payment_date, payment_reference, notes, recorded_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
        [
          crypto.randomUUID(),
          item.company_id,
          item.id,
          payAmt,
          paymentDate || new Date().toISOString().slice(0, 10),
          paymentReference || null,
          notes || null,
          req.auth.userId,
        ]
      );

      const upd = await client.query(
        `UPDATE public.payroll_items
            SET paid_amount = $1, outstanding_balance = $2, payment_status = $3,
                payslip_released = CASE WHEN $3 = 'paid' THEN TRUE ELSE payslip_released END,
                payslip_released_at = CASE WHEN $3 = 'paid' THEN COALESCE(payslip_released_at, NOW()) ELSE payslip_released_at END,
                updated_at = NOW()
          WHERE id = $4 RETURNING *`,
        [newPaid, outstanding, nextStatus, item.id]
      );

      await client.query(
        `INSERT INTO public.paynote_sync_log (id, company_id, source_type, source_id, revision, payload, status)
         VALUES ($1,$2,'payment',$3,1,$4::jsonb,'pending')`,
        [
          crypto.randomUUID(),
          item.company_id,
          item.id,
          JSON.stringify({
            employeeId: item.employee_id,
            period: item.period_month,
            netPayable: Number(item.net_payable),
            paidAmount: newPaid,
            outstandingBalance: outstanding,
            paymentStatus: nextStatus,
            paymentReference,
          }),
        ]
      );

      return { item: upd.rows[0] };
    });

    if (result.error) return res.json({ success: false, message: result.error });
    res.json({ success: true, item: result.item });
  })
);

// ============================================================================
// CLAIMS / REIMBURSEMENTS (PDF p.14) - No self-approval enforced on server
// ============================================================================
export const claimsRouter = Router();
claimsRouter.use(requireAuth, requireMfa, attachAccessContext);

claimsRouter.get(
  '/',
  asyncHandler(async (req, res) => {
    if (req.access.isExternalSupervisor) return res.status(403).json({ success: false, message: 'Not authorised.' });
    const rows = req.access.isAdmin
      ? await query(
          `SELECT c.*, r.name AS employee_name
             FROM public.expense_claims c
             LEFT JOIN public.employee_roster r ON r.company_id = c.company_id AND r.id = c.employee_id
            WHERE c.company_id = $1 ORDER BY c.created_at DESC`,
          [req.access.companyId]
        )
      : await query(
          'SELECT * FROM public.expense_claims WHERE company_id = $1 AND employee_id = $2 ORDER BY created_at DESC',
          [req.access.companyId, req.access.employeeId]
        );
    res.json({ success: true, claims: rows.rows });
  })
);

claimsRouter.post(
  '/',
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    const empId = req.access.employeeId;
    if (!empId) return res.status(403).json({ success: false, message: 'Employee profile required.' });
    const ins = await query(
      `INSERT INTO public.expense_claims
        (id, company_id, employee_id, submitted_by_user_id, category, amount, currency, project_code, description, receipt_file_id, claim_date)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING *`,
      [
        crypto.randomUUID(),
        req.access.companyId,
        empId,
        req.auth.userId,
        b.category || 'Transport',
        Number(b.amount || 0),
        b.currency || 'SGD',
        b.projectCode || null,
        b.description || null,
        b.receiptFileId || null,
        b.claimDate || new Date().toISOString().slice(0, 10),
      ]
    );
    res.json({ success: true, claim: ins.rows[0] });
  })
);

claimsRouter.post(
  '/:id/decide',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const { decision, note, paymentReference } = req.body || {};
    if (!['approved', 'rejected', 'paid'].includes(decision)) {
      return res.json({ success: false, message: 'Invalid decision.' });
    }
    const existing = await query('SELECT * FROM public.expense_claims WHERE id = $1 AND company_id = $2 LIMIT 1', [
      req.params.id,
      req.access.companyId,
    ]);
    if (existing.rows.length === 0) return res.json({ success: false, message: 'Claim not found.' });
    if (existing.rows[0].submitted_by_user_id === req.auth.userId && decision === 'approved') {
      return res.status(403).json({ success: false, message: 'Self-approval of claims is not permitted.' });
    }

    const upd = await query(
      `UPDATE public.expense_claims
          SET status = $1, reviewed_by = $2, reviewed_at = NOW(), review_note = $3, payment_reference = COALESCE($4, payment_reference)
        WHERE id = $5 RETURNING *`,
      [decision, req.auth.userId, note || null, paymentReference || null, req.params.id]
    );
    res.json({ success: true, claim: upd.rows[0] });
  })
);

// ============================================================================
// CAREER PROGRESSION (PDF p.14)
// ============================================================================
export const careerRouter = Router();
careerRouter.use(requireAuth, requireMfa, attachAccessContext);

careerRouter.get(
  '/',
  asyncHandler(async (req, res) => {
    if (req.access.isExternalSupervisor) return res.status(403).json({ success: false, message: 'Not authorised.' });
    const rows = req.access.isAdmin
      ? await query(
          `SELECT c.*, r.name AS employee_name
             FROM public.career_progressions c
             LEFT JOIN public.employee_roster r ON r.company_id = c.company_id AND r.id = c.employee_id
            WHERE c.company_id = $1 ORDER BY c.effective_date DESC`,
          [req.access.companyId]
        )
      : await query(
          "SELECT id, employee_id, old_designation, new_designation, effective_date, letter_file_id, status, released_at FROM public.career_progressions WHERE company_id = $1 AND employee_id = $2 AND status = 'released' ORDER BY effective_date DESC",
          [req.access.companyId, req.access.employeeId]
        );
    res.json({ success: true, progressions: rows.rows });
  })
);

careerRouter.post(
  '/',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    const ins = await query(
      `INSERT INTO public.career_progressions
        (id, company_id, employee_id, old_designation, new_designation, old_salary, new_salary, effective_date, status, initiated_by, notes)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'pending_management',$9,$10) RETURNING *`,
      [
        crypto.randomUUID(),
        req.access.companyId,
        b.employeeId,
        b.oldDesignation || null,
        b.newDesignation,
        b.oldSalary != null ? Number(b.oldSalary) : null,
        b.newSalary != null ? Number(b.newSalary) : null,
        b.effectiveDate || new Date().toISOString().slice(0, 10),
        req.auth.userId,
        b.notes || null,
      ]
    );
    res.json({ success: true, progression: ins.rows[0] });
  })
);

careerRouter.post(
  '/:id/release',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const upd = await query(
      `UPDATE public.career_progressions
          SET status = 'released', approved_by = COALESCE(approved_by, $1), released_by = $1, released_at = NOW()
        WHERE id = $2 AND company_id = $3 RETURNING *`,
      [req.auth.userId, req.params.id, req.access.companyId]
    );
    if (upd.rows.length > 0 && upd.rows[0].new_designation) {
      await query('UPDATE public.employee_roster SET role = $1, updated_at = NOW() WHERE company_id = $2 AND id = $3', [
        upd.rows[0].new_designation,
        req.access.companyId,
        upd.rows[0].employee_id,
      ]);
    }
    res.json({ success: true, progression: upd.rows[0] });
  })
);

// ============================================================================
// WORKFORCE INTELLIGENCE (Management-Only - PDF p.14)
// ============================================================================
export const intelligenceRouter = Router();
intelligenceRouter.use(requireAuth, requireMfa, attachAccessContext, requireHrAdmin);

intelligenceRouter.get(
  '/summary',
  asyncHandler(async (req, res) => {
    const companyId = req.access.companyId;
    const [roster, events, leaves, payroll] = await Promise.all([
      query('SELECT id, department, joined_date, status FROM public.employee_roster WHERE company_id = $1', [companyId]),
      query('SELECT verification_status, declared_hours, approved_hours FROM public.attendance_events WHERE company_id = $1', [companyId]),
      query('SELECT status, is_emergency, total_days FROM public.leave_requests WHERE company_id = $1', [companyId]),
      query('SELECT payment_status, net_payable, paid_amount FROM public.payroll_items WHERE company_id = $1', [companyId]),
    ]);

    const flagged = events.rows.filter((e) => e.verification_status === 'needs_review').length;
    const totalHours = events.rows.reduce((s, e) => s + Number(e.approved_hours || e.declared_hours || 0), 0);
    const emergencyCount = leaves.rows.filter((l) => l.is_emergency).length;
    const totalPayroll = payroll.rows.reduce((s, p) => s + Number(p.net_payable || 0), 0);
    const totalPaid = payroll.rows.reduce((s, p) => s + Number(p.paid_amount || 0), 0);

    res.json({
      success: true,
      metrics: {
        activeHeadcount: roster.rows.filter((r) => r.status === 'Active').length + 1,
        totalLoggedHours: Number(totalHours.toFixed(1)),
        flaggedAttendanceCount: flagged,
        emergencyLeaveCount: emergencyCount,
        totalPayrollLiability: Number(totalPayroll.toFixed(2)),
        totalPayrollPaid: Number(totalPaid.toFixed(2)),
        outstandingPayroll: Number(Math.max(0, totalPayroll - totalPaid).toFixed(2)),
      },
    });
  })
);

// ============================================================================
// PAYNOTE DATA EXCHANGE LOG (PDF p.11, p.15)
// ============================================================================
export const paynoteRouter = Router();
paynoteRouter.use(requireAuth, requireMfa, attachAccessContext, requireHrAdmin);

paynoteRouter.get(
  '/exchange-log',
  asyncHandler(async (req, res) => {
    const rows = await query(
      'SELECT * FROM public.paynote_sync_log WHERE company_id = $1 ORDER BY created_at DESC LIMIT 100',
      [req.access.companyId]
    );
    res.json({ success: true, entries: rows.rows });
  })
);
