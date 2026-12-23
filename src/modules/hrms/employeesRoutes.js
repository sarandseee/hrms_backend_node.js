import { Router } from 'express';
import multer from 'multer';
import { query, withTransaction } from '../../db/pool.js';
import { asyncHandler } from '../../middleware/errors.js';
import { requireAuth, requireMfa, requireCompany, requireAdmin } from '../../middleware/auth.js';
import { saveStorageFile, readStorageFile, sanitizeSegment, contentTypeFromName } from '../../utils/storage.js';

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 20 * 1024 * 1024 } });

export const employeesRouter = Router();
employeesRouter.use(requireAuth, requireMfa, requireCompany);

async function getAdminEmployeeRow(companyId, companyName) {
  const res = await query(
    `SELECT u.id AS user_id, u.email, p.full_name, p.first_name, p.last_name,
            p.designation, p.mobile, p.nationality, p.gender, p.date_of_birth, p.avatar_url,
            cm.created_at
       FROM public.company_memberships cm
       JOIN auth.users u ON u.id = cm.user_id
       LEFT JOIN public.profiles p ON p.id = u.id
      WHERE cm.company_id = $1 AND lower(cm.role) IN ('owner', 'admin', 'administrator')
      ORDER BY cm.created_at ASC
      LIMIT 1`,
    [companyId]
  );
  if (res.rows.length === 0) return null;
  const r = res.rows[0];
  return {
    id: 'EMP-001',
    userId: r.user_id,
    name: r.full_name || r.email?.split('@')[0] || 'Administrator',
    firstName: r.first_name || '',
    lastName: r.last_name || '',
    email: r.email || '',
    role: r.designation || 'Administrator',
    appRole: 'Administrator',
    department: 'Executive',
    manager: '—',
    phone: r.mobile || '—',
    site: 'Headquarters',
    address: '—',
    joinedDate: r.created_at ? new Date(r.created_at).toISOString().slice(0, 10) : '',
    nationality: r.nationality || '—',
    gender: r.gender || '—',
    dateOfBirth: r.date_of_birth || '—',
    status: 'Active',
    avatar: r.avatar_url || null,
    companyName: companyName || '',
    isAdminRow: true,
  };
}

function mapRosterRow(r) {
  return {
    id: r.id,
    name: r.name,
    firstName: r.first_name || '',
    lastName: r.last_name || '',
    email: r.email || '',
    department: r.department || 'Unassigned',
    role: r.role || '',
    appRole: r.app_role || 'Employee',
    manager: r.manager || '',
    phone: r.phone || '',
    site: r.site || '',
    address: r.address || '',
    joinedDate: r.joined_date || '',
    nationality: r.nationality || '',
    gender: r.gender || '',
    dateOfBirth: r.date_of_birth || '',
    status: r.status || 'Active',
    avatar: r.avatar || null,
    isPublic: Boolean(r.is_public),
    companyName: r.company_name || '',
    updatedAt: r.updated_at,
    isAdminRow: false,
  };
}

employeesRouter.get(
  '/',
  asyncHandler(async (req, res) => {
    const companyId = req.company.companyId;
    const [adminRow, rosterRes] = await Promise.all([
      getAdminEmployeeRow(companyId, req.company.companyName),
      query('SELECT * FROM public.employee_roster WHERE company_id = $1 ORDER BY position ASC, created_at ASC', [
        companyId,
      ]).catch(() =>
        query('SELECT * FROM public.employee_roster WHERE company_id = $1 ORDER BY position ASC, id ASC', [
          companyId,
        ])
      ),
    ]);
    const list = [];
    if (adminRow) list.push(adminRow);
    for (const r of rosterRes.rows) {
      list.push(mapRosterRow(r));
    }
    res.json({ success: true, employees: list, isAdmin: req.company.isAdmin });
  })
);

employeesRouter.get(
  '/count',
  asyncHandler(async (req, res) => {
    const cnt = await query('SELECT COUNT(*)::int AS cnt FROM public.employee_roster WHERE company_id = $1', [
      req.company.companyId,
    ]);
    res.json({ success: true, count: (cnt.rows[0]?.cnt || 0) + 1 });
  })
);

employeesRouter.post(
  '/',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const body = req.body || {};
    const name = String(body.name || `${body.firstName || ''} ${body.lastName || ''}`).trim();
    const email = String(body.email || '').trim().toLowerCase();
    if (!name) return res.json({ success: false, message: 'Employee name is required.' });
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.json({ success: false, message: 'A valid work email is required.' });
    }

    const companyId = req.company.companyId;
    const dup = await query(
      'SELECT id FROM public.employee_roster WHERE company_id = $1 AND lower(email) = $2 LIMIT 1',
      [companyId, email]
    );
    if (dup.rows.length > 0) {
      return res.json({ success: false, message: 'An employee with this email already exists.' });
    }

    const created = await withTransaction(async (client) => {
      const existing = await client.query(
        'SELECT id, position FROM public.employee_roster WHERE company_id = $1',
        [companyId]
      );
      let maxNum = 1;
      let maxPos = 0;
      for (const r of existing.rows) {
        const m = /^EMP-(\d+)$/i.exec(r.id);
        if (m) maxNum = Math.max(maxNum, Number(m[1]));
        maxPos = Math.max(maxPos, Number(r.position || 0));
      }
      const nextId = `EMP-${String(maxNum + 1).padStart(3, '0')}`;
      const ins = await client.query(
        `INSERT INTO public.employee_roster
          (company_id, id, position, name, first_name, last_name, email, department, role, app_role,
           manager, phone, site, address, joined_date, nationality, gender, date_of_birth, status, avatar,
           company_name, legal_entity_name, industry, company_size, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'Employee',$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,NOW())
         RETURNING *`,
        [
          companyId,
          nextId,
          maxPos + 1,
          name,
          body.firstName || name.split(' ')[0] || '',
          body.lastName || name.split(' ').slice(1).join(' ') || '',
          email,
          body.department || 'Unassigned',
          body.role || 'Employee',
          body.manager || '',
          body.phone || '',
          body.site || 'Headquarters',
          body.address || '',
          body.joinedDate || new Date().toISOString().slice(0, 10),
          body.nationality || '',
          body.gender || '',
          body.dateOfBirth || '',
          body.status || 'Active',
          body.avatar || null,
          req.company.companyName || '',
          req.company.legalCompanyName || '',
          req.company.sector || '',
          req.company.employeeCount || '',
        ]
      );
      return ins.rows[0];
    });

    res.json({ success: true, employee: mapRosterRow(created) });
  })
);

employeesRouter.put(
  '/:employeeId/status',
  requireAdmin,
  asyncHandler(async (req, res) => {
    if (req.params.employeeId === 'EMP-001') {
      return res.json({ success: false, message: 'Administrator status cannot be modified here.' });
    }
    const status = String(req.body?.status || '').trim();
    const upd = await query(
      'UPDATE public.employee_roster SET status = $1, updated_at = NOW() WHERE company_id = $2 AND id = $3 RETURNING *',
      [status, req.company.companyId, req.params.employeeId]
    );
    if (upd.rows.length === 0) return res.json({ success: false, message: 'Employee not found.' });
    res.json({ success: true, employee: mapRosterRow(upd.rows[0]) });
  })
);

employeesRouter.delete(
  '/:employeeId',
  requireAdmin,
  asyncHandler(async (req, res) => {
    if (req.params.employeeId === 'EMP-001') {
      return res.json({ success: false, message: 'Administrator cannot be deleted.' });
    }
    const del = await query(
      'DELETE FROM public.employee_roster WHERE company_id = $1 AND id = $2 RETURNING id',
      [req.company.companyId, req.params.employeeId]
    );
    if (del.rows.length === 0) return res.json({ success: false, message: 'Employee not found.' });
    res.json({ success: true });
  })
);

employeesRouter.post(
  '/transfer',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const ids = Array.isArray(req.body?.employeeIds) ? req.body.employeeIds : [];
    const targetDept = String(req.body?.targetDepartment || req.body?.department || '').trim();
    if (!ids.length || !targetDept) {
      return res.json({ success: false, message: 'Select employees and a target department.' });
    }
    await query(
      'UPDATE public.employee_roster SET department = $1, updated_at = NOW() WHERE company_id = $2 AND id = ANY($3::text[])',
      [targetDept, req.company.companyId, ids]
    );
    res.json({ success: true });
  })
);

employeesRouter.get(
  '/:employeeId/edit',
  asyncHandler(async (req, res) => {
    const empId = req.params.employeeId;
    const companyId = req.company.companyId;
    const [rosterRes, detailsRes] = await Promise.all([
      query('SELECT * FROM public.employee_roster WHERE company_id = $1 AND id = $2 LIMIT 1', [companyId, empId]),
      query('SELECT * FROM public.employee_details WHERE company_id = $1 AND employee_id = $2 LIMIT 1', [companyId, empId]),
    ]);

    let employee = null;
    if (empId === 'EMP-001') {
      employee = await getAdminEmployeeRow(companyId, req.company.companyName);
    } else if (rosterRes.rows.length > 0) {
      employee = mapRosterRow(rosterRes.rows[0]);
    }
    if (!employee) return res.json({ success: false, message: 'Employee not found.' });

    res.json({
      success: true,
      employee,
      details: detailsRes.rows[0] || {},
    });
  })
);

employeesRouter.put(
  '/:employeeId',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const empId = req.params.employeeId;
    const companyId = req.company.companyId;
    const data = req.body || {};

    // Update basic roster columns when applicable
    if (empId !== 'EMP-001') {
      const fullName =
        data.display_name ||
        `${data.first_name || ''} ${data.last_name || ''}`.trim() ||
        data.name;
      await query(
        `UPDATE public.employee_roster
            SET name = COALESCE($1, name),
                first_name = COALESCE($2, first_name),
                last_name = COALESCE($3, last_name),
                email = COALESCE($4, email),
                department = COALESCE($5, department),
                role = COALESCE($6, role),
                manager = COALESCE($7, manager),
                phone = COALESCE($8, phone),
                site = COALESCE($9, site),
                status = COALESCE($10, status),
                nationality = COALESCE($11, nationality),
                gender = COALESCE($12, gender),
                date_of_birth = COALESCE($13, date_of_birth),
                avatar = COALESCE($14, avatar),
                updated_at = NOW()
          WHERE company_id = $15 AND id = $16`,
        [
          fullName || null,
          data.first_name || data.firstName || null,
          data.last_name || data.lastName || null,
          data.work_email || data.email || null,
          data.main_department || data.department || null,
          data.designation || data.job_title || data.role || null,
          data.reporting_manager || data.manager || null,
          data.personal_mobile_number || data.phone || null,
          data.work_location || data.site || null,
          data.status || null,
          data.nationality || null,
          data.gender || null,
          data.date_of_birth || data.dateOfBirth || null,
          data.avatar || null,
          companyId,
          empId,
        ]
      );
    }

    // Upsert only columns that actually exist in employee_details
    const colRes = await query(
      `SELECT column_name FROM information_schema.columns
        WHERE table_schema = 'public' AND table_name = 'employee_details'`
    );
    const validCols = new Set(colRes.rows.map((r) => r.column_name));
    validCols.delete('company_id');
    validCols.delete('employee_id');
    validCols.delete('updated_at');

    const detailsInput = data.details && typeof data.details === 'object' ? data.details : data;
    const cols = [];
    const vals = [companyId, empId];
    for (const [k, v] of Object.entries(detailsInput)) {
      if (validCols.has(k) && (typeof v !== 'object' || v === null)) {
        cols.push(k);
        vals.push(v === '' ? null : v);
      }
    }

    if (cols.length > 0) {
      const insertCols = ['company_id', 'employee_id', ...cols].join(', ');
      const placeholders = vals.map((_, i) => `$${i + 1}`).join(', ');
      const updates = cols.map((c) => `${c} = EXCLUDED.${c}`).join(', ');
      await query(
        `INSERT INTO public.employee_details (${insertCols}, updated_at)
         VALUES (${placeholders}, NOW())
         ON CONFLICT (company_id, employee_id) DO UPDATE SET ${updates}, updated_at = NOW()`,
        vals
      );
    }

    res.json({ success: true, message: 'Employee profile saved.' });
  })
);

employeesRouter.post(
  '/:employeeId/documents',
  upload.single('file'),
  asyncHandler(async (req, res) => {
    if (!req.file) return res.json({ success: false, message: 'No file uploaded.' });
    const field = sanitizeSegment(req.body?.field || 'document');
    const filename = `${Date.now()}_${sanitizeSegment(req.file.originalname)}`;
    const rel = `employees/${sanitizeSegment(req.company.companyId)}/${sanitizeSegment(req.params.employeeId)}/${field}/${filename}`;
    const saved = await saveStorageFile(rel, req.file.buffer);
    res.json({
      success: true,
      document: {
        field,
        name: filename,
        originalName: req.file.originalname,
        size: req.file.size,
        url: `/api/v1/hrms/employees/${req.params.employeeId}/documents/${field}/${filename}`,
        storagePath: saved.path,
      },
    });
  })
);

employeesRouter.get(
  '/:employeeId/documents',
  asyncHandler(async (req, res) => {
    res.json({ success: true, documents: [] });
  })
);

employeesRouter.get(
  '/:employeeId/documents/:field/:name',
  asyncHandler(async (req, res) => {
    const rel = `employees/${sanitizeSegment(req.company.companyId)}/${sanitizeSegment(req.params.employeeId)}/${sanitizeSegment(req.params.field)}/${sanitizeSegment(req.params.name)}`;
    const data = await readStorageFile(rel);
    res.setHeader('Content-Type', contentTypeFromName(req.params.name));
    res.send(data);
  })
);
