import { Router } from 'express';
import crypto from 'node:crypto';
import multer from 'multer';
import sanitizeHtml from 'sanitize-html';
import { query } from '../../db/pool.js';
import { env } from '../../config/env.js';
import { asyncHandler } from '../../middleware/errors.js';
import { requireAuth, requireMfa, requireCompany, requireAdmin } from '../../middleware/auth.js';
import {
  saveStorageFile,
  readStorageFile,
  sanitizeSegment,
  contentTypeFromName,
  ALLOWED_UPLOAD_SCOPES,
} from '../../utils/storage.js';

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 100 * 1024 * 1024 } });

// --- Notifications ---
export const notificationsRouter = Router();
notificationsRouter.use(requireAuth, requireMfa);

const DEFAULT_PREFS = {
  attendanceAlerts: true,
  earlyPunchOut: true,
  documentExpiry: true,
  supportUpdates: true,
  securityAlerts: true,
  employeeUpdates: true,
  departmentUpdates: true,
  systemAnnouncements: true,
};

notificationsRouter.get(
  '/preferences',
  asyncHandler(async (req, res) => {
    const resDb = await query('SELECT preferences FROM public.notification_preferences WHERE user_id = $1', [
      req.auth.userId,
    ]);
    res.json({
      success: true,
      preferences: { ...DEFAULT_PREFS, ...(resDb.rows[0]?.preferences || {}) },
    });
  })
);

notificationsRouter.put(
  '/preferences',
  asyncHandler(async (req, res) => {
    const prefs = { ...DEFAULT_PREFS, ...(req.body?.preferences || req.body || {}) };
    await query(
      `INSERT INTO public.notification_preferences (user_id, preferences, updated_at)
       VALUES ($1, $2::jsonb, NOW())
       ON CONFLICT (user_id) DO UPDATE SET preferences = EXCLUDED.preferences, updated_at = NOW()`,
      [req.auth.userId, JSON.stringify(prefs)]
    );
    res.json({ success: true, preferences: prefs });
  })
);

notificationsRouter.get(
  '/',
  asyncHandler(async (req, res) => {
    const rows = await query(
      `SELECT id, type, title, message, link, created_at AS "createdAt", read_at AS "readAt"
         FROM public.user_notifications
        WHERE user_id = $1
        ORDER BY created_at DESC LIMIT 100`,
      [req.auth.userId]
    );
    res.json({
      success: true,
      notifications: rows.rows,
      unreadCount: rows.rows.filter((n) => !n.readAt).length,
    });
  })
);

notificationsRouter.post(
  '/test',
  asyncHandler(async (req, res) => {
    const ins = await query(
      `INSERT INTO public.user_notifications (id, user_id, type, title, message, link)
       VALUES ($1,$2,'system','Test Notification','Your in-app notification channel is working properly.','/dashboard/notifications')
       RETURNING id, type, title, message, link, created_at AS "createdAt", read_at AS "readAt"`,
      [crypto.randomUUID(), req.auth.userId]
    );
    res.json({ success: true, notification: ins.rows[0] });
  })
);

notificationsRouter.post(
  '/read-all',
  asyncHandler(async (req, res) => {
    await query('UPDATE public.user_notifications SET read_at = NOW() WHERE user_id = $1 AND read_at IS NULL', [
      req.auth.userId,
    ]);
    res.json({ success: true });
  })
);

notificationsRouter.post(
  '/:id/read',
  asyncHandler(async (req, res) => {
    await query('UPDATE public.user_notifications SET read_at = NOW() WHERE id = $1 AND user_id = $2', [
      req.params.id,
      req.auth.userId,
    ]);
    res.json({ success: true });
  })
);

notificationsRouter.delete(
  '/',
  asyncHandler(async (req, res) => {
    await query('DELETE FROM public.user_notifications WHERE user_id = $1', [req.auth.userId]);
    res.json({ success: true });
  })
);

notificationsRouter.delete(
  '/:id',
  asyncHandler(async (req, res) => {
    await query('DELETE FROM public.user_notifications WHERE id = $1 AND user_id = $2', [
      req.params.id,
      req.auth.userId,
    ]);
    res.json({ success: true });
  })
);

// --- Employee Document Expiry Alerts ---
export const employeeAlertsRouter = Router();
employeeAlertsRouter.use(requireAuth, requireMfa, requireCompany);

employeeAlertsRouter.get(
  '/documents',
  asyncHandler(async (req, res) => {
    const rows = await query(
      `SELECT d.employee_id, r.name, r.department, r.role,
              d.work_pass_type, d.work_pass_expiry_date,
              d.passport_number, d.passport_expiry_date,
              d.identity_doc_type, d.identity_doc_expiry_date
         FROM public.employee_details d
         LEFT JOIN public.employee_roster r ON r.company_id = d.company_id AND r.id = d.employee_id
        WHERE d.company_id = $1
          AND (d.work_pass_expiry_date IS NOT NULL OR d.passport_expiry_date IS NOT NULL OR d.identity_doc_expiry_date IS NOT NULL)`,
      [req.company.companyId]
    );
    res.json({ success: true, alerts: rows.rows });
  })
);

employeeAlertsRouter.post(
  '/documents/notify',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const count = Number(req.body?.count || 0);
    await query(
      `INSERT INTO public.user_notifications (id, user_id, type, title, message, link)
       VALUES ($1,$2,'document_expiry','Document Expiry Reminder',$3,'/dashboard/settings/notifications/employee-alerts')`,
      [crypto.randomUUID(), req.auth.userId, `Reminder sent for ${count || 'upcoming'} expiring employee document(s).`]
    );
    res.json({ success: true });
  })
);

// --- Support Tickets (backed by support_logs + in-memory ticket store fallback) ---
export const supportRouter = Router();
supportRouter.use(requireAuth, requireMfa, requireCompany);

function sanitizeRichText(html) {
  return sanitizeHtml(String(html || ''), {
    allowedTags: sanitizeHtml.defaults.allowedTags.concat(['img', 'h1', 'h2', 'u', 's']),
    allowedAttributes: {
      ...sanitizeHtml.defaults.allowedAttributes,
      img: ['src', 'alt'],
      a: ['href', 'target', 'rel'],
    },
  });
}

supportRouter.get(
  '/tickets',
  asyncHandler(async (req, res) => {
    const rows = await query(
      `SELECT DISTINCT ON (ticket_reference)
              ticket_reference AS reference, event_type AS status, actor_name AS "createdBy",
              actor_email AS "createdByEmail", summary AS title, details, created_at AS "createdAt"
         FROM public.support_logs
        WHERE company_id = $1
        ORDER BY ticket_reference, created_at ASC`,
      [req.company.companyId]
    );
    const tickets = rows.rows.map((r) => ({
      reference: r.reference,
      title: r.title,
      description: r.details?.description || '',
      priority: r.details?.priority || 'medium',
      category: r.details?.category || 'General',
      status: r.details?.status || 'open',
      createdBy: r.createdBy,
      createdByEmail: r.createdByEmail,
      createdAt: r.createdAt,
    }));
    res.json({ success: true, tickets });
  })
);

supportRouter.get(
  '/logs',
  asyncHandler(async (req, res) => {
    const rows = await query(
      `SELECT id, ticket_reference AS reference, event_type AS "eventType",
              actor_name AS "actorName", actor_email AS "actorEmail",
              summary, details, created_at AS "createdAt"
         FROM public.support_logs
        WHERE company_id = $1
        ORDER BY created_at DESC LIMIT 200`,
      [req.company.companyId]
    );
    res.json({ success: true, logs: rows.rows });
  })
);

supportRouter.get(
  '/tickets/assignees',
  asyncHandler(async (req, res) => {
    const rows = await query(
      'SELECT id, name, email, role FROM public.employee_roster WHERE company_id = $1 ORDER BY name ASC',
      [req.company.companyId]
    );
    res.json({ success: true, assignees: rows.rows });
  })
);

supportRouter.get(
  '/tickets/:reference',
  asyncHandler(async (req, res) => {
    const rows = await query(
      `SELECT * FROM public.support_logs WHERE company_id = $1 AND ticket_reference = $2 ORDER BY created_at ASC`,
      [req.company.companyId, req.params.reference]
    );
    if (rows.rows.length === 0) return res.json({ success: false, message: 'Ticket not found.' });
    const first = rows.rows[0];
    res.json({
      success: true,
      ticket: {
        reference: first.ticket_reference,
        title: first.summary,
        description: first.details?.description || '',
        priority: first.details?.priority || 'medium',
        category: first.details?.category || 'General',
        status: rows.rows[rows.rows.length - 1].details?.status || first.details?.status || 'open',
        createdBy: first.actor_name,
        createdByEmail: first.actor_email,
        createdAt: first.created_at,
        remarks: rows.rows.slice(1).map((r) => ({
          id: r.id,
          eventType: r.event_type,
          actorName: r.actor_name,
          summary: r.summary,
          details: r.details,
          createdAt: r.created_at,
        })),
      },
    });
  })
);

supportRouter.get(
  '/tickets/:reference/logs',
  asyncHandler(async (req, res) => {
    const rows = await query(
      `SELECT * FROM public.support_logs WHERE company_id = $1 AND ticket_reference = $2 ORDER BY created_at DESC`,
      [req.company.companyId, req.params.reference]
    );
    res.json({ success: true, logs: rows.rows });
  })
);

supportRouter.post(
  '/tickets',
  upload.array('attachments', 10),
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    const title = String(b.title || b.subject || '').trim();
    if (!title) return res.json({ success: false, message: 'Ticket title is required.' });
    const ref = `TKT-${Date.now().toString().slice(-6)}`;
    const details = {
      description: sanitizeRichText(b.description || ''),
      priority: b.priority || 'medium',
      category: b.category || 'General',
      status: 'open',
    };
    await query(
      `INSERT INTO public.support_logs
        (id, company_id, ticket_reference, event_type, actor_id, actor_name, actor_email, summary, details)
       VALUES ($1,$2,$3,'TICKET_CREATED',$4,$5,$6,$7,$8::jsonb)`,
      [
        crypto.randomUUID(),
        req.company.companyId,
        ref,
        req.auth.userId,
        b.actorName || req.auth.email,
        req.auth.email,
        title,
        JSON.stringify(details),
      ]
    );
    res.json({ success: true, ticket: { reference: ref, title, ...details } });
  })
);

supportRouter.put(
  '/tickets/:reference',
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    await query(
      `INSERT INTO public.support_logs
        (id, company_id, ticket_reference, event_type, actor_id, actor_name, actor_email, summary, details)
       VALUES ($1,$2,$3,'TICKET_UPDATED',$4,$5,$6,$7,$8::jsonb)`,
      [
        crypto.randomUUID(),
        req.company.companyId,
        req.params.reference,
        req.auth.userId,
        req.auth.email,
        req.auth.email,
        b.title || 'Ticket updated',
        JSON.stringify({ status: b.status || 'open', priority: b.priority || 'medium' }),
      ]
    );
    res.json({ success: true });
  })
);

supportRouter.post(
  '/tickets/:reference/remarks',
  asyncHandler(async (req, res) => {
    const text = String(req.body?.remark || req.body?.message || '').trim();
    if (!text) return res.json({ success: false, message: 'Remark cannot be empty.' });
    await query(
      `INSERT INTO public.support_logs
        (id, company_id, ticket_reference, event_type, actor_id, actor_name, actor_email, summary, details)
       VALUES ($1,$2,$3,'REMARK_ADDED',$4,$5,$6,$7,$8::jsonb)`,
      [
        crypto.randomUUID(),
        req.company.companyId,
        req.params.reference,
        req.auth.userId,
        req.auth.email,
        req.auth.email,
        text.slice(0, 120),
        JSON.stringify({ message: sanitizeRichText(text) }),
      ]
    );
    res.json({ success: true });
  })
);

supportRouter.delete(
  '/tickets/:reference',
  requireAdmin,
  asyncHandler(async (req, res) => {
    await query('DELETE FROM public.support_logs WHERE company_id = $1 AND ticket_reference = $2', [
      req.company.companyId,
      req.params.reference,
    ]);
    res.json({ success: true });
  })
);

// --- Feedback ---
export const feedbackRouter = Router();
feedbackRouter.use(requireAuth, requireMfa);
const feedbackList = [];

feedbackRouter.get('/', (_req, res) => res.json({ success: true, feedback: feedbackList }));
feedbackRouter.post('/', (req, res) => {
  const item = { id: crypto.randomUUID(), ...req.body, userId: req.auth.userId, createdAt: new Date().toISOString() };
  feedbackList.unshift(item);
  res.json({ success: true, feedback: item });
});

// --- File Upload & Public Serving ---
export const filesRouter = Router();

filesRouter.get(
  '/public/*',
  asyncHandler(async (req, res) => {
    const rel = req.params[0];
    const data = await readStorageFile(rel);
    res.setHeader('Content-Type', contentTypeFromName(rel));
    res.send(data);
  })
);

filesRouter.post(
  '/upload',
  requireAuth,
  upload.single('file'),
  asyncHandler(async (req, res) => {
    if (!req.file) return res.json({ success: false, message: 'No file provided.' });
    const scope = sanitizeSegment(req.body?.scope || 'company-logo');
    if (!ALLOWED_UPLOAD_SCOPES.has(scope)) {
      return res.json({ success: false, message: 'Invalid upload scope.' });
    }
    const filename = `${Date.now()}_${sanitizeSegment(req.file.originalname)}`;
    const rel = `${scope}/${sanitizeSegment(req.auth.userId)}/${filename}`;
    const saved = await saveStorageFile(rel, req.file.buffer);
    res.json({
      success: true,
      url: saved.publicUrl,
      path: saved.path,
      filename,
      size: req.file.size,
      contentType: req.file.mimetype,
    });
  })
);

filesRouter.post(
  '/exports',
  requireAuth,
  upload.single('file'),
  asyncHandler(async (req, res) => {
    if (!req.file) return res.json({ success: false, message: 'No file provided.' });
    const filename = `${Date.now()}_${sanitizeSegment(req.file.originalname)}`;
    const rel = `export/${sanitizeSegment(req.auth.userId)}/${filename}`;
    const saved = await saveStorageFile(rel, req.file.buffer);
    res.json({ success: true, url: saved.publicUrl, path: saved.path });
  })
);

export const STORAGE_PUBLIC_BASE = env.storage.publicBaseUrl;
