import { Router } from 'express';
import crypto from 'node:crypto';
import { query } from '../../db/pool.js';
import { asyncHandler } from '../../middleware/errors.js';
import { requireAuth, requireMfa, requireCompany, requireAdmin } from '../../middleware/auth.js';

export const settingsRouter = Router();
settingsRouter.use(requireAuth, requireMfa, requireCompany);

// --- Company Settings ---
settingsRouter.get(
  '/company',
  asyncHandler(async (req, res) => {
    const [compRes, linksRes] = await Promise.all([
      query('SELECT * FROM public.companies WHERE id = $1 LIMIT 1', [req.company.companyId]),
      query('SELECT id, platform, profile_url AS "profileUrl" FROM public.company_social_links WHERE company_id = $1', [
        req.company.companyId,
      ]),
    ]);
    const c = compRes.rows[0];
    res.json({
      success: true,
      company: c
        ? {
            id: c.id,
            name: c.name,
            legalName: c.legal_name,
            sector: c.sector,
            mobile: c.mobile,
            foundedDate: c.founded_date,
            employeeCount: c.employee_count,
            logoUrl: c.logo_url,
          }
        : null,
      socialLinks: linksRes.rows,
    });
  })
);

settingsRouter.put(
  '/company',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    const upd = await query(
      `UPDATE public.companies
          SET name = COALESCE($1, name),
              legal_name = COALESCE($2, legal_name),
              sector = COALESCE($3, sector),
              mobile = COALESCE($4, mobile),
              founded_date = COALESCE($5, founded_date),
              employee_count = COALESCE($6, employee_count),
              logo_url = COALESCE($7, logo_url),
              updated_at = NOW()
        WHERE id = $8 RETURNING *`,
      [
        b.name || null,
        b.legalName || null,
        b.sector || null,
        b.mobile || null,
        b.foundedDate || null,
        b.employeeCount ? String(b.employeeCount) : null,
        b.logoUrl || null,
        req.company.companyId,
      ]
    );
    res.json({ success: true, company: upd.rows[0] });
  })
);

// --- Profile Settings ---
settingsRouter.get(
  '/profile',
  asyncHandler(async (req, res) => {
    const pRes = await query('SELECT * FROM public.profiles WHERE id = $1 LIMIT 1', [req.auth.userId]);
    const p = pRes.rows[0];
    res.json({
      success: true,
      profile: p
        ? {
            firstName: p.first_name,
            lastName: p.last_name,
            fullName: p.full_name,
            designation: p.designation,
            nationality: p.nationality,
            mobile: p.mobile,
            dateOfBirth: p.date_of_birth,
            gender: p.gender,
            avatarUrl: p.avatar_url,
            isPublicProfile: Boolean(p.is_public_profile),
          }
        : {},
    });
  })
);

settingsRouter.put(
  '/profile',
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    const fullName =
      b.fullName || `${b.firstName || ''} ${b.lastName || ''}`.trim() || null;
    await query(
      `UPDATE public.profiles
          SET first_name = COALESCE($1, first_name),
              last_name = COALESCE($2, last_name),
              full_name = COALESCE($3, full_name),
              designation = COALESCE($4, designation),
              nationality = COALESCE($5, nationality),
              mobile = COALESCE($6, mobile),
              date_of_birth = COALESCE($7, date_of_birth),
              gender = COALESCE($8, gender),
              avatar_url = COALESCE($9, avatar_url),
              updated_at = NOW()
        WHERE id = $10`,
      [
        b.firstName || null,
        b.lastName || null,
        fullName,
        b.designation || null,
        b.nationality || null,
        b.mobile || null,
        b.dateOfBirth || null,
        b.gender || null,
        b.avatarUrl || null,
        req.auth.userId,
      ]
    );
    res.json({ success: true });
  })
);

// --- Company Locations ---
settingsRouter.get(
  '/locations',
  asyncHandler(async (req, res) => {
    const rows = await query(
      `SELECT id, name, address, city, country, latitude, longitude, place_id AS "placeId",
              is_hq AS "isHq", created_at AS "createdAt"
         FROM public.company_locations
        WHERE company_id = $1
        ORDER BY is_hq DESC, name ASC`,
      [req.company.companyId]
    );
    res.json({ success: true, locations: rows.rows });
  })
);

settingsRouter.post(
  '/locations',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    if (!String(b.name || '').trim()) return res.json({ success: false, message: 'Location name is required.' });
    const ins = await query(
      `INSERT INTO public.company_locations
        (id, company_id, name, address, city, country, latitude, longitude, place_id, is_hq, created_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING *`,
      [
        crypto.randomUUID(),
        req.company.companyId,
        String(b.name).trim(),
        b.address || '',
        b.city || '',
        b.country || '',
        b.latitude != null ? Number(b.latitude) : null,
        b.longitude != null ? Number(b.longitude) : null,
        b.placeId || null,
        Boolean(b.isHq),
        req.auth.userId,
      ]
    );
    res.json({ success: true, location: ins.rows[0] });
  })
);

settingsRouter.put(
  '/locations/:id',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    const upd = await query(
      `UPDATE public.company_locations
          SET name = COALESCE($1, name),
              address = COALESCE($2, address),
              city = COALESCE($3, city),
              country = COALESCE($4, country),
              latitude = COALESCE($5, latitude),
              longitude = COALESCE($6, longitude),
              is_hq = COALESCE($7, is_hq),
              updated_at = NOW()
        WHERE id = $8 AND company_id = $9
        RETURNING *`,
      [
        b.name || null,
        b.address !== undefined ? b.address : null,
        b.city !== undefined ? b.city : null,
        b.country !== undefined ? b.country : null,
        b.latitude != null ? Number(b.latitude) : null,
        b.longitude != null ? Number(b.longitude) : null,
        b.isHq !== undefined ? Boolean(b.isHq) : null,
        req.params.id,
        req.company.companyId,
      ]
    );
    res.json({ success: true, location: upd.rows[0] });
  })
);

settingsRouter.delete(
  '/locations/:id',
  requireAdmin,
  asyncHandler(async (req, res) => {
    await query('DELETE FROM public.company_locations WHERE id = $1 AND company_id = $2', [
      req.params.id,
      req.company.companyId,
    ]);
    res.json({ success: true });
  })
);

// --- Sites Overview ---
export const sitesRouter = Router();
sitesRouter.use(requireAuth, requireMfa, requireCompany);

sitesRouter.get(
  '/',
  asyncHandler(async (req, res) => {
    const rows = await query(
      `SELECT id, name, address, city, country, latitude, longitude, is_hq AS "isHq"
         FROM public.company_locations
        WHERE company_id = $1
        ORDER BY is_hq DESC, name ASC`,
      [req.company.companyId]
    );
    res.json({ success: true, sites: rows.rows });
  })
);
