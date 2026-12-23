import { Router } from 'express';
import crypto from 'node:crypto';
import multer from 'multer';
import { query, withTransaction } from '../../db/pool.js';
import { asyncHandler } from '../../middleware/errors.js';
import { requireAuth, requireMfa } from '../../middleware/auth.js';
import { saveStorageFile, readStorageFile, sanitizeSegment, contentTypeFromName } from '../../utils/storage.js';
import { attachAccessContext, requireHrAdmin, logAudit } from './rbac.js';

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 25 * 1024 * 1024 } });

// Allowed fields an employee can request to change via HR approval (PDF p.4)
const REQUESTABLE_FIELDS = new Map([
  ['personal_mobile_number', 'contact'],
  ['personal_email', 'contact'],
  ['address_line1', 'contact'],
  ['city', 'contact'],
  ['postal_code', 'contact'],
  ['primary_contact_name', 'emergency'],
  ['primary_contact_relationship', 'emergency'],
  ['primary_contact_phone', 'emergency'],
  ['bank_name', 'bank'],
  ['account_holder_name', 'bank'],
  ['bank_account_number', 'bank'],
  ['avatar', 'photo'],
]);

// ---------------------------------------------------------------------------
// Authenticated Private File API (PDF p.4, p.12, p.16)
// Payslips, identity documents, and evidence are NEVER served on public URLs.
// ---------------------------------------------------------------------------
export const privateFilesRouter = Router();
privateFilesRouter.use(requireAuth, requireMfa, attachAccessContext);

privateFilesRouter.post(
  '/upload',
  upload.single('file'),
  asyncHandler(async (req, res) => {
    if (!req.file) return res.json({ success: false, message: 'No file provided.' });
    const category = sanitizeSegment(req.body?.category || 'document');
    const ownerEmpId = req.access.isAdmin
      ? sanitizeSegment(req.body?.ownerEmployeeId || req.access.employeeId || 'company')
      : sanitizeSegment(req.access.employeeId || 'unknown');

    if (!req.access.isAdmin && !req.access.employeeId) {
      return res.status(403).json({ success: false, message: 'Not authorised to upload files.' });
    }

    const fileId = crypto.randomUUID();
    const safeName = sanitizeSegment(req.file.originalname);
    const rel = `private/${sanitizeSegment(req.access.companyId)}/${ownerEmpId}/${category}/${fileId}_${safeName}`;
    await saveStorageFile(rel, req.file.buffer);

    const released = req.access.isAdmin ? Boolean(req.body?.releasedToEmployee === 'true' || req.body?.releasedToEmployee === true) : true;
    const ins = await query(
      `INSERT INTO public.private_files
        (id, company_id, owner_employee_id, category, file_name, storage_path, mime_type, file_size, released_to_employee, uploaded_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
       RETURNING id, category, file_name AS "fileName", mime_type AS "mimeType", file_size AS "fileSize", released_to_employee AS "releasedToEmployee", created_at AS "createdAt"`,
      [
        fileId,
        req.access.companyId,
        ownerEmpId,
        category,
        req.file.originalname,
        rel,
        req.file.mimetype || contentTypeFromName(req.file.originalname),
        req.file.size,
        released,
        req.auth.userId,
      ]
    );

    res.json({ success: true, file: ins.rows[0] });
  })
);

privateFilesRouter.get(
  '/',
  asyncHandler(async (req, res) => {
    // External supervisors cannot access private documents/payslips (PDF p.7)
    if (req.access.isExternalSupervisor) {
      return res.status(403).json({ success: false, message: 'External supervisors cannot access private files.' });
    }

    let rows;
    if (req.access.isAdmin) {
      const empFilter = req.query.employeeId ? String(req.query.employeeId) : null;
      rows = await query(
        `SELECT id, owner_employee_id AS "ownerEmployeeId", category, file_name AS "fileName",
                mime_type AS "mimeType", file_size AS "fileSize", released_to_employee AS "releasedToEmployee", created_at AS "createdAt"
           FROM public.private_files
          WHERE company_id = $1 AND ($2::text IS NULL OR owner_employee_id = $2)
          ORDER BY created_at DESC`,
        [req.access.companyId, empFilter]
      );
    } else {
      rows = await query(
        `SELECT id, owner_employee_id AS "ownerEmployeeId", category, file_name AS "fileName",
                mime_type AS "mimeType", file_size AS "fileSize", released_to_employee AS "releasedToEmployee", created_at AS "createdAt"
           FROM public.private_files
          WHERE company_id = $1 AND owner_employee_id = $2 AND released_to_employee = TRUE
          ORDER BY created_at DESC`,
        [req.access.companyId, req.access.employeeId]
      );
    }
    res.json({ success: true, files: rows.rows });
  })
);

privateFilesRouter.get(
  '/:fileId/download',
  asyncHandler(async (req, res) => {
    if (req.access.isExternalSupervisor) {
      return res.status(403).json({ success: false, message: 'External supervisors cannot download private files.' });
    }
    const fRes = await query(
      'SELECT * FROM public.private_files WHERE id = $1 AND company_id = $2 LIMIT 1',
      [req.params.fileId, req.access.companyId]
    );
    if (fRes.rows.length === 0) return res.status(404).json({ success: false, message: 'File not found.' });
    const f = fRes.rows[0];

    if (!req.access.isAdmin) {
      if (f.owner_employee_id !== req.access.employeeId || !f.released_to_employee) {
        return res.status(403).json({ success: false, message: 'Not authorised to access this file.' });
      }
    }

    const data = await readStorageFile(f.storage_path);
    res.setHeader('Content-Type', f.mime_type || contentTypeFromName(f.file_name));
    res.setHeader('Content-Disposition', `private; filename="${encodeURIComponent(f.file_name)}"`);
    res.setHeader('Cache-Control', 'no-store');
    res.send(data);
  })
);

// ---------------------------------------------------------------------------
// Employee Profile Change Requests (PDF p.4)
// ---------------------------------------------------------------------------
export const profileRequestsRouter = Router();
profileRequestsRouter.use(requireAuth, requireMfa, attachAccessContext);

profileRequestsRouter.get(
  '/',
  asyncHandler(async (req, res) => {
    if (req.access.isExternalSupervisor) {
      return res.status(403).json({ success: false, message: 'Not authorised.' });
    }

    let rows;
    if (req.access.isAdmin) {
      const status = req.query.status ? String(req.query.status) : null;
      rows = await query(
        `SELECT pr.*, r.name AS employee_name
           FROM public.profile_change_requests pr
           LEFT JOIN public.employee_roster r ON r.company_id = pr.company_id AND r.id = pr.employee_id
          WHERE pr.company_id = $1 AND ($2::text IS NULL OR pr.status = $2)
          ORDER BY pr.created_at DESC`,
        [req.access.companyId, status]
      );
    } else {
      rows = await query(
        `SELECT * FROM public.profile_change_requests
          WHERE company_id = $1 AND employee_id = $2
          ORDER BY created_at DESC`,
        [req.access.companyId, req.access.employeeId]
      );
    }
    res.json({ success: true, requests: rows.rows });
  })
);

profileRequestsRouter.post(
  '/',
  asyncHandler(async (req, res) => {
    if (req.access.isExternalSupervisor || !req.access.employeeId) {
      return res.status(403).json({ success: false, message: 'Only employees can submit profile change requests.' });
    }
    const { fieldName, newValue, effectiveDate, evidenceFileId } = req.body || {};
    const category = REQUESTABLE_FIELDS.get(fieldName);
    if (!category) {
      return res.json({
        success: false,
        message: 'This field cannot be edited directly or requested via self-service. Contact HR.',
      });
    }

    // Look up current value strictly on server
    const detRes = await query(
      `SELECT "${fieldName}" AS val FROM public.employee_details WHERE company_id = $1 AND employee_id = $2 LIMIT 1`,
      [req.access.companyId, req.access.employeeId]
    );
    const oldValue = detRes.rows[0]?.val ?? null;

    const ins = await query(
      `INSERT INTO public.profile_change_requests
        (id, company_id, employee_id, requested_by_user_id, category, field_name, old_value, new_value, evidence_file_id, effective_date, status)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'pending') RETURNING *`,
      [
        crypto.randomUUID(),
        req.access.companyId,
        req.access.employeeId,
        req.auth.userId,
        category,
        fieldName,
        oldValue != null ? String(oldValue) : null,
        newValue != null ? String(newValue) : null,
        evidenceFileId || null,
        effectiveDate || null,
      ]
    );

    res.json({ success: true, request: ins.rows[0] });
  })
);

profileRequestsRouter.post(
  '/:id/decide',
  requireHrAdmin,
  asyncHandler(async (req, res) => {
    const { decision, note } = req.body || {};
    if (!['approved', 'rejected'].includes(decision)) {
      return res.json({ success: false, message: 'Decision must be approved or rejected.' });
    }

    const rRes = await query(
      'SELECT * FROM public.profile_change_requests WHERE id = $1 AND company_id = $2 LIMIT 1',
      [req.params.id, req.access.companyId]
    );
    if (rRes.rows.length === 0) return res.json({ success: false, message: 'Request not found.' });
    const pr = rRes.rows[0];
    if (pr.status !== 'pending') return res.json({ success: false, message: 'Already reviewed.' });

    await withTransaction(async (client) => {
      await client.query(
        `UPDATE public.profile_change_requests
            SET status = $1, reviewed_by = $2, reviewed_at = NOW(), review_note = $3
          WHERE id = $4`,
        [decision, req.auth.userId, note || null, pr.id]
      );

      if (decision === 'approved' && REQUESTABLE_FIELDS.has(pr.field_name)) {
        // Apply approved change to authoritative employee_details
        await client.query(
          `INSERT INTO public.employee_details (company_id, employee_id, "${pr.field_name}", updated_at)
           VALUES ($1, $2, $3, NOW())
           ON CONFLICT (company_id, employee_id) DO UPDATE SET "${pr.field_name}" = EXCLUDED."${pr.field_name}", updated_at = NOW()`,
          [pr.company_id, pr.employee_id, pr.new_value]
        );
        // Mirror phone/avatar to employee_roster
        if (pr.field_name === 'personal_mobile_number') {
          await client.query('UPDATE public.employee_roster SET phone = $1, updated_at = NOW() WHERE company_id = $2 AND id = $3', [
            pr.new_value,
            pr.company_id,
            pr.employee_id,
          ]);
        }
        if (pr.field_name === 'avatar') {
          await client.query('UPDATE public.employee_roster SET avatar = $1, updated_at = NOW() WHERE company_id = $2 AND id = $3', [
            pr.new_value,
            pr.company_id,
            pr.employee_id,
          ]);
        }
      }
    });

    await logAudit({
      companyId: req.access.companyId,
      actorUserId: req.auth.userId,
      actorRole: req.access.role,
      entityType: 'profile_change_request',
      entityId: pr.id,
      action: `PROFILE_CHANGE_${decision.toUpperCase()}`,
      oldValue: { [pr.field_name]: pr.old_value },
      newValue: { [pr.field_name]: pr.new_value },
      reason: note || null,
    });

    res.json({ success: true, status: decision });
  })
);
