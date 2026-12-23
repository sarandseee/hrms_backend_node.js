import { Router } from 'express';
import crypto from 'node:crypto';
import multer from 'multer';
import { query } from '../../db/pool.js';
import { env } from '../../config/env.js';
import { asyncHandler } from '../../middleware/errors.js';
import { requireAuth, requireMfa, requireCompany, requireAdmin } from '../../middleware/auth.js';
import { saveStorageFile, readStorageFile, deleteStorageFile, sanitizeSegment, contentTypeFromName } from '../../utils/storage.js';
import { signHmacUrl, verifyHmacUrl } from '../../utils/jwt.js';

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 100 * 1024 * 1024 } });

export const departmentsRouter = Router();

// Public signed-file download (before auth middleware)
departmentsRouter.get(
  '/files/signed/:token',
  asyncHandler(async (req, res) => {
    const raw = Buffer.from(req.params.token, 'base64url').toString('utf8');
    const [fileId, expStr, sig] = raw.split('.');
    if (!fileId || !expStr || !sig) return res.status(400).send('Invalid signed link.');
    if (Number(expStr) < Date.now()) return res.status(410).send('Signed link expired.');
    if (!verifyHmacUrl(`${fileId}.${expStr}`, sig)) return res.status(403).send('Invalid signature.');

    const fileRes = await query('SELECT * FROM public.department_source_files WHERE id = $1 LIMIT 1', [fileId]);
    if (fileRes.rows.length === 0) return res.status(404).send('File not found.');
    const f = fileRes.rows[0];
    const data = await readStorageFile(f.file_path);
    res.setHeader('Content-Type', f.file_type || contentTypeFromName(f.name));
    if (req.query.download === '1') {
      res.setHeader('Content-Disposition', `attachment; filename="${encodeURIComponent(f.name)}"`);
    }
    res.send(data);
  })
);

departmentsRouter.use(requireAuth, requireMfa, requireCompany);

function mapDepartment(d, roles = [], memberCount = 0, openSeats = 0) {
  return {
    id: d.id,
    organizationId: d.organization_id,
    departmentType: d.department_type,
    name: d.name,
    code: d.department_code,
    parentDepartmentId: d.parent_department_id,
    leadId: d.department_lead_id,
    leadName: d.lead_name,
    leadRole: d.lead_role,
    leadAvatar: d.lead_avatar,
    leadEmail: d.lead_email,
    formationDate: d.formation_date,
    description: d.description,
    status: d.status || 'active',
    iconName: d.icon_name,
    logoIcon: d.logo_icon,
    paletteIndex: d.palette_index,
    jobRoles: roles,
    employeeCount: memberCount,
    openPositions: openSeats,
    createdAt: d.created_at,
    updatedAt: d.updated_at,
  };
}

departmentsRouter.get(
  '/',
  asyncHandler(async (req, res) => {
    const orgId = req.company.companyId;
    const [deptRes, rolesRes, empRes, posRes] = await Promise.all([
      query('SELECT * FROM public.departments WHERE organization_id = $1 ORDER BY department_type ASC, name ASC', [orgId]),
      query('SELECT * FROM public.department_job_roles WHERE organization_id = $1 ORDER BY title ASC', [orgId]),
      query('SELECT department FROM public.employee_roster WHERE company_id = $1', [orgId]),
      query("SELECT department_id, COALESCE(SUM(openings), 0)::int AS seats FROM public.department_open_positions WHERE organization_id = $1 AND status = 'open' GROUP BY department_id", [orgId]),
    ]);

    const rolesByDept = new Map();
    for (const r of rolesRes.rows) {
      if (!rolesByDept.has(r.department_id)) rolesByDept.set(r.department_id, []);
      rolesByDept.get(r.department_id).push({ id: r.id, title: r.title });
    }
    const posByDept = new Map(posRes.rows.map((r) => [r.department_id, r.seats]));

    const departments = deptRes.rows.map((d) => {
      const cnt = empRes.rows.filter((e) => String(e.department || '').toLowerCase() === String(d.name || '').toLowerCase()).length;
      return mapDepartment(d, rolesByDept.get(d.id) || [], cnt, posByDept.get(d.id) || 0);
    });
    res.json({ success: true, departments, isAdmin: req.company.isAdmin });
  })
);

departmentsRouter.get(
  '/form-data',
  asyncHandler(async (req, res) => {
    const empRes = await query(
      'SELECT id, name, role, email, avatar, department FROM public.employee_roster WHERE company_id = $1 ORDER BY name ASC',
      [req.company.companyId]
    );
    res.json({ success: true, employees: empRes.rows });
  })
);

departmentsRouter.post(
  '/',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    if (!String(b.name || '').trim()) return res.json({ success: false, message: 'Department name is required.' });
    const id = crypto.randomUUID();
    const orgId = req.company.companyId;

    const ins = await query(
      `INSERT INTO public.departments
        (id, organization_id, department_type, name, department_code, parent_department_id,
         department_lead_id, lead_name, lead_role, lead_avatar, lead_email, formation_date,
         description, status, icon_name, logo_icon, palette_index)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,'active',$14,$15,$16)
       RETURNING *`,
      [
        id,
        orgId,
        b.departmentType || 'MAIN',
        String(b.name).trim(),
        b.code || String(b.name).trim().toUpperCase().slice(0, 6),
        b.parentDepartmentId || null,
        b.leadId || null,
        b.leadName || null,
        b.leadRole || null,
        b.leadAvatar || null,
        b.leadEmail || null,
        b.formationDate || new Date().toISOString().slice(0, 10),
        b.description || '',
        b.iconName || 'Building02Icon',
        b.logoIcon || null,
        Number(b.paletteIndex || 0),
      ]
    );

    if (Array.isArray(b.jobRoles)) {
      for (const title of b.jobRoles) {
        if (!String(title || '').trim()) continue;
        await query(
          'INSERT INTO public.department_job_roles (id, department_id, organization_id, title) VALUES ($1,$2,$3,$4)',
          [crypto.randomUUID(), id, orgId, String(title).trim()]
        );
      }
    }

    await query(
      `INSERT INTO public.department_audit_logs (id, organization_id, department_id, user_id, action, details)
       VALUES ($1,$2,$3,$4,'CREATE_DEPARTMENT',$5::jsonb)`,
      [crypto.randomUUID(), orgId, id, req.auth.userId, JSON.stringify({ name: b.name })]
    );

    res.json({ success: true, department: mapDepartment(ins.rows[0]) });
  })
);

departmentsRouter.put(
  '/:id',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    const orgId = req.company.companyId;
    const upd = await query(
      `UPDATE public.departments
          SET name = COALESCE($1, name),
              department_code = COALESCE($2, department_code),
              department_lead_id = COALESCE($3, department_lead_id),
              lead_name = COALESCE($4, lead_name),
              lead_role = COALESCE($5, lead_role),
              lead_avatar = COALESCE($6, lead_avatar),
              lead_email = COALESCE($7, lead_email),
              description = COALESCE($8, description),
              icon_name = COALESCE($9, icon_name),
              palette_index = COALESCE($10, palette_index),
              updated_at = NOW()
        WHERE id = $11 AND organization_id = $12
        RETURNING *`,
      [
        b.name || null,
        b.code || null,
        b.leadId || null,
        b.leadName || null,
        b.leadRole || null,
        b.leadAvatar || null,
        b.leadEmail || null,
        b.description !== undefined ? b.description : null,
        b.iconName || null,
        b.paletteIndex !== undefined ? Number(b.paletteIndex) : null,
        req.params.id,
        orgId,
      ]
    );
    if (upd.rows.length === 0) return res.json({ success: false, message: 'Department not found.' });
    res.json({ success: true, department: mapDepartment(upd.rows[0]) });
  })
);

departmentsRouter.put(
  '/:id/status',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const status = String(req.body?.status || 'active');
    await query('UPDATE public.departments SET status = $1, updated_at = NOW() WHERE id = $2 AND organization_id = $3', [
      status,
      req.params.id,
      req.company.companyId,
    ]);
    res.json({ success: true });
  })
);

departmentsRouter.delete(
  '/:id',
  requireAdmin,
  asyncHandler(async (req, res) => {
    await query('DELETE FROM public.departments WHERE id = $1 AND organization_id = $2', [
      req.params.id,
      req.company.companyId,
    ]);
    res.json({ success: true });
  })
);

departmentsRouter.post(
  '/:id/employees',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const deptRes = await query('SELECT name FROM public.departments WHERE id = $1 AND organization_id = $2', [
      req.params.id,
      req.company.companyId,
    ]);
    if (deptRes.rows.length === 0) return res.json({ success: false, message: 'Department not found.' });
    const ids = Array.isArray(req.body?.employeeIds) ? req.body.employeeIds : [];
    if (ids.length > 0) {
      await query(
        'UPDATE public.employee_roster SET department = $1, updated_at = NOW() WHERE company_id = $2 AND id = ANY($3::text[])',
        [deptRes.rows[0].name, req.company.companyId, ids]
      );
    }
    res.json({ success: true });
  })
);

departmentsRouter.delete(
  '/:id/employees/:employeeId',
  requireAdmin,
  asyncHandler(async (req, res) => {
    await query(
      "UPDATE public.employee_roster SET department = 'Unassigned', updated_at = NOW() WHERE company_id = $1 AND id = $2",
      [req.company.companyId, req.params.employeeId]
    );
    res.json({ success: true });
  })
);

departmentsRouter.get(
  '/:id/logs',
  asyncHandler(async (req, res) => {
    const logs = await query(
      `SELECT id, action, details, user_id AS "userId", created_at AS "createdAt"
         FROM public.department_audit_logs
        WHERE organization_id = $1 AND department_id = $2
        ORDER BY created_at DESC LIMIT 200`,
      [req.company.companyId, req.params.id]
    );
    res.json({ success: true, logs: logs.rows });
  })
);

departmentsRouter.post(
  '/:id/logs',
  asyncHandler(async (req, res) => {
    await query(
      `INSERT INTO public.department_audit_logs (id, organization_id, department_id, user_id, action, details)
       VALUES ($1,$2,$3,$4,$5,$6::jsonb)`,
      [
        crypto.randomUUID(),
        req.company.companyId,
        req.params.id,
        req.auth.userId,
        req.body?.action || 'NOTE',
        JSON.stringify(req.body?.details || {}),
      ]
    );
    res.json({ success: true });
  })
);

// --- Open Positions ---
departmentsRouter.get(
  '/:id/positions',
  asyncHandler(async (req, res) => {
    const rows = await query(
      `SELECT * FROM public.department_open_positions WHERE organization_id = $1 AND department_id = $2 ORDER BY created_at DESC`,
      [req.company.companyId, req.params.id]
    );
    res.json({ success: true, positions: rows.rows });
  })
);

departmentsRouter.post(
  '/:id/positions',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    const ins = await query(
      `INSERT INTO public.department_open_positions
        (id, department_id, organization_id, title, openings, employment_type, status, description, target_date, created_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *`,
      [
        crypto.randomUUID(),
        req.params.id,
        req.company.companyId,
        String(b.title || 'New Role').trim(),
        Number(b.openings || 1),
        b.employment_type || b.employmentType || 'Full-Time',
        b.status || 'open',
        b.description || '',
        b.target_date || b.targetDate || null,
        req.auth.userId,
      ]
    );
    res.json({ success: true, position: ins.rows[0] });
  })
);

departmentsRouter.put(
  '/:id/positions/:positionId',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    const upd = await query(
      `UPDATE public.department_open_positions
          SET title = COALESCE($1, title),
              openings = COALESCE($2, openings),
              employment_type = COALESCE($3, employment_type),
              status = COALESCE($4, status),
              description = COALESCE($5, description),
              target_date = COALESCE($6, target_date),
              updated_at = NOW()
        WHERE id = $7 AND department_id = $8 AND organization_id = $9
        RETURNING *`,
      [
        b.title || null,
        b.openings !== undefined ? Number(b.openings) : null,
        b.employment_type || b.employmentType || null,
        b.status || null,
        b.description !== undefined ? b.description : null,
        b.target_date || b.targetDate || null,
        req.params.positionId,
        req.params.id,
        req.company.companyId,
      ]
    );
    res.json({ success: true, position: upd.rows[0] });
  })
);

departmentsRouter.delete(
  '/:id/positions/:positionId',
  requireAdmin,
  asyncHandler(async (req, res) => {
    await query(
      'DELETE FROM public.department_open_positions WHERE id = $1 AND department_id = $2 AND organization_id = $3',
      [req.params.positionId, req.params.id, req.company.companyId]
    );
    res.json({ success: true });
  })
);

// --- Projects ---
departmentsRouter.get(
  '/:id/projects',
  asyncHandler(async (req, res) => {
    const rows = await query(
      `SELECT * FROM public.department_projects WHERE organization_id = $1 AND department_id = $2 ORDER BY created_at DESC`,
      [req.company.companyId, req.params.id]
    );
    res.json({ success: true, projects: rows.rows });
  })
);

departmentsRouter.post(
  '/:id/projects',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    const ins = await query(
      `INSERT INTO public.department_projects
        (id, department_id, organization_id, name, description, status, priority, start_date, due_date, progress, owner_name, created_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING *`,
      [
        crypto.randomUUID(),
        req.params.id,
        req.company.companyId,
        String(b.name || 'New Project').trim(),
        b.description || '',
        b.status || 'planning',
        b.priority || 'medium',
        b.start_date || b.startDate || null,
        b.due_date || b.dueDate || null,
        Math.min(100, Math.max(0, Number(b.progress || 0))),
        b.owner_name || b.ownerName || '',
        req.auth.userId,
      ]
    );
    res.json({ success: true, project: ins.rows[0] });
  })
);

departmentsRouter.put(
  '/:id/projects/:projectId',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    const upd = await query(
      `UPDATE public.department_projects
          SET name = COALESCE($1, name),
              description = COALESCE($2, description),
              status = COALESCE($3, status),
              priority = COALESCE($4, priority),
              start_date = COALESCE($5, start_date),
              due_date = COALESCE($6, due_date),
              progress = COALESCE($7, progress),
              owner_name = COALESCE($8, owner_name),
              updated_at = NOW()
        WHERE id = $9 AND department_id = $10 AND organization_id = $11
        RETURNING *`,
      [
        b.name || null,
        b.description !== undefined ? b.description : null,
        b.status || null,
        b.priority || null,
        b.start_date || b.startDate || null,
        b.due_date || b.dueDate || null,
        b.progress !== undefined ? Number(b.progress) : null,
        b.owner_name || b.ownerName || null,
        req.params.projectId,
        req.params.id,
        req.company.companyId,
      ]
    );
    res.json({ success: true, project: upd.rows[0] });
  })
);

departmentsRouter.delete(
  '/:id/projects/:projectId',
  requireAdmin,
  asyncHandler(async (req, res) => {
    await query(
      'DELETE FROM public.department_projects WHERE id = $1 AND department_id = $2 AND organization_id = $3',
      [req.params.projectId, req.params.id, req.company.companyId]
    );
    res.json({ success: true });
  })
);

// --- Source Files ---
function buildSignedUrl(fileId, download = false) {
  const exp = Date.now() + 15 * 60 * 1000;
  const sig = signHmacUrl(`${fileId}.${exp}`);
  const token = Buffer.from(`${fileId}.${exp}.${sig}`, 'utf8').toString('base64url');
  return `${env.storage.signedBaseUrl}/${token}${download ? '?download=1' : ''}`;
}

departmentsRouter.get(
  '/:id/files',
  asyncHandler(async (req, res) => {
    const filesRes = await query(
      'SELECT * FROM public.department_source_files WHERE organization_id = $1 AND department_id = $2 ORDER BY updated_at DESC',
      [req.company.companyId, req.params.id]
    );
    res.json({ success: true, files: filesRes.rows });
  })
);

departmentsRouter.post(
  '/:id/files',
  upload.single('file'),
  asyncHandler(async (req, res) => {
    if (!req.file) return res.json({ success: false, message: 'No file provided.' });
    const fileId = crypto.randomUUID();
    const safeName = sanitizeSegment(req.file.originalname);
    const rel = `departments/${sanitizeSegment(req.company.companyId)}/${sanitizeSegment(req.params.id)}/${Date.now()}_${safeName}`;
    await saveStorageFile(rel, req.file.buffer);
    const ext = safeName.includes('.') ? safeName.split('.').pop().toLowerCase() : '';

    const ins = await query(
      `INSERT INTO public.department_source_files
        (id, organization_id, department_id, name, file_path, file_size, file_type, extension, version, uploaded_by_id, uploaded_by_email)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'v1.0',$9,$10) RETURNING *`,
      [
        fileId,
        req.company.companyId,
        req.params.id,
        req.file.originalname,
        rel,
        req.file.size,
        req.file.mimetype || contentTypeFromName(req.file.originalname),
        ext,
        req.auth.userId,
        req.auth.email,
      ]
    );
    res.json({ success: true, file: ins.rows[0] });
  })
);

departmentsRouter.put(
  '/files/:fileId/name',
  asyncHandler(async (req, res) => {
    const name = String(req.body?.name || '').trim();
    if (!name) return res.json({ success: false, message: 'Name is required.' });
    await query('UPDATE public.department_source_files SET name = $1, updated_at = NOW() WHERE id = $2 AND organization_id = $3', [
      name,
      req.params.fileId,
      req.company.companyId,
    ]);
    res.json({ success: true });
  })
);

departmentsRouter.delete(
  '/files/:fileId',
  asyncHandler(async (req, res) => {
    const found = await query('SELECT file_path FROM public.department_source_files WHERE id = $1 AND organization_id = $2', [
      req.params.fileId,
      req.company.companyId,
    ]);
    if (found.rows.length > 0) {
      await deleteStorageFile(found.rows[0].file_path);
      await query('DELETE FROM public.department_source_files WHERE id = $1', [req.params.fileId]);
    }
    res.json({ success: true });
  })
);

departmentsRouter.get(
  '/files/:fileId/download-url',
  asyncHandler(async (req, res) => {
    res.json({ success: true, url: buildSignedUrl(req.params.fileId, true) });
  })
);

departmentsRouter.get(
  '/files/:fileId/preview-url',
  asyncHandler(async (req, res) => {
    res.json({ success: true, url: buildSignedUrl(req.params.fileId, false) });
  })
);
