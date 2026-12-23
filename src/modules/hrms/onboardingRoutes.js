import { Router } from 'express';
import crypto from 'node:crypto';
import { query, withTransaction } from '../../db/pool.js';
import { asyncHandler } from '../../middleware/errors.js';
import { requireAuth, requireMfa } from '../../middleware/auth.js';

export const onboardingRouter = Router();
onboardingRouter.use(requireAuth, requireMfa);

async function getOnboardingState(userId) {
  const [sessionRes, profileRes, memberRes] = await Promise.all([
    query('SELECT * FROM public.onboarding_sessions WHERE user_id = $1 LIMIT 1', [userId]),
    query('SELECT * FROM public.profiles WHERE id = $1 LIMIT 1', [userId]),
    query(
      `SELECT cm.company_id, cm.role, c.*
         FROM public.company_memberships cm
         JOIN public.companies c ON c.id = cm.company_id
        WHERE cm.user_id = $1
        ORDER BY cm.created_at ASC LIMIT 1`,
      [userId]
    ),
  ]);

  const session = sessionRes.rows[0] || null;
  const profile = profileRes.rows[0] || null;
  const company = memberRes.rows[0] || null;

  let socialLinks = [];
  if (company) {
    const slRes = await query(
      'SELECT id, platform, profile_url AS "profileUrl" FROM public.company_social_links WHERE company_id = $1 ORDER BY platform ASC',
      [company.company_id]
    );
    socialLinks = slRes.rows;
  }

  return {
    success: true,
    isOnboarded: Boolean(profile?.is_onboarded),
    currentStep: session?.current_step || (company ? 'personal-details' : 'company'),
    status: session?.status || (profile?.is_onboarded ? 'completed' : 'in_progress'),
    company: company
      ? {
          id: company.company_id,
          name: company.name,
          legalName: company.legal_name,
          sector: company.sector,
          mobile: company.mobile,
          foundedDate: company.founded_date,
          employeeCount: company.employee_count,
          logoUrl: company.logo_url,
        }
      : null,
    profile: profile
      ? {
          firstName: profile.first_name,
          lastName: profile.last_name,
          fullName: profile.full_name,
          designation: profile.designation,
          nationality: profile.nationality,
          mobile: profile.mobile,
          dateOfBirth: profile.date_of_birth,
          gender: profile.gender,
          avatarUrl: profile.avatar_url,
        }
      : null,
    socialLinks,
  };
}

onboardingRouter.get(
  '/state',
  asyncHandler(async (req, res) => {
    res.json(await getOnboardingState(req.auth.userId));
  })
);

onboardingRouter.post(
  '/company',
  asyncHandler(async (req, res) => {
    const { name, legalName, sector, mobile, foundedDate } = req.body || {};
    if (!String(name || '').trim()) {
      return res.json({ success: false, message: 'Company name is required.' });
    }

    await withTransaction(async (client) => {
      const existing = await client.query(
        'SELECT company_id FROM public.company_memberships WHERE user_id = $1 LIMIT 1',
        [req.auth.userId]
      );
      let companyId = existing.rows[0]?.company_id;

      if (!companyId) {
        companyId = crypto.randomUUID();
        await client.query(
          `INSERT INTO public.companies (id, name, legal_name, sector, mobile, founded_date)
           VALUES ($1, $2, $3, $4, $5, $6)`,
          [
            companyId,
            String(name).trim(),
            legalName ? String(legalName).trim() : String(name).trim(),
            sector ? String(sector).trim() : null,
            mobile ? String(mobile).trim() : null,
            foundedDate || null,
          ]
        );
        await client.query(
          `INSERT INTO public.company_memberships (id, company_id, user_id, role)
           VALUES ($1, $2, $3, 'owner')`,
          [crypto.randomUUID(), companyId, req.auth.userId]
        );
      } else {
        await client.query(
          `UPDATE public.companies
              SET name = $1, legal_name = $2, sector = $3, mobile = $4, founded_date = $5, updated_at = NOW()
            WHERE id = $6`,
          [
            String(name).trim(),
            legalName ? String(legalName).trim() : String(name).trim(),
            sector ? String(sector).trim() : null,
            mobile ? String(mobile).trim() : null,
            foundedDate || null,
            companyId,
          ]
        );
      }

      await client.query(
        `INSERT INTO public.onboarding_sessions (user_id, company_id, current_step, status)
         VALUES ($1, $2, 'personal-details', 'in_progress')
         ON CONFLICT (user_id) DO UPDATE SET company_id = $2, current_step = 'personal-details', updated_at = NOW()`,
        [req.auth.userId, companyId]
      );
    });

    res.json(await getOnboardingState(req.auth.userId));
  })
);

onboardingRouter.post(
  '/personal-details',
  asyncHandler(async (req, res) => {
    const { firstName, lastName, designation, nationality, mobile, dateOfBirth, gender } = req.body || {};
    if (!String(firstName || '').trim() || !String(lastName || '').trim()) {
      return res.json({ success: false, message: 'First name and last name are required.' });
    }
    const fullName = `${String(firstName).trim()} ${String(lastName).trim()}`.trim();
    await query(
      `INSERT INTO public.profiles (id, first_name, last_name, full_name, designation, nationality, mobile, date_of_birth, gender, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW())
       ON CONFLICT (id) DO UPDATE SET
         first_name = EXCLUDED.first_name,
         last_name = EXCLUDED.last_name,
         full_name = EXCLUDED.full_name,
         designation = EXCLUDED.designation,
         nationality = EXCLUDED.nationality,
         mobile = EXCLUDED.mobile,
         date_of_birth = EXCLUDED.date_of_birth,
         gender = EXCLUDED.gender,
         updated_at = NOW()`,
      [
        req.auth.userId,
        String(firstName).trim(),
        String(lastName).trim(),
        fullName,
        designation || null,
        nationality || null,
        mobile || null,
        dateOfBirth || null,
        gender || null,
      ]
    );
    await query(
      "UPDATE public.onboarding_sessions SET current_step = 'employees', updated_at = NOW() WHERE user_id = $1",
      [req.auth.userId]
    );
    res.json(await getOnboardingState(req.auth.userId));
  })
);

onboardingRouter.post(
  '/employees',
  asyncHandler(async (req, res) => {
    const employeeCount = req.body?.employeeCount ?? req.body?.count;
    if (!employeeCount) {
      return res.json({ success: false, message: 'Employee count is required.' });
    }
    const mem = await query('SELECT company_id FROM public.company_memberships WHERE user_id = $1 LIMIT 1', [
      req.auth.userId,
    ]);
    if (mem.rows.length === 0) {
      return res.json({ success: false, message: 'Please complete company details first.' });
    }
    await query('UPDATE public.companies SET employee_count = $1, updated_at = NOW() WHERE id = $2', [
      String(employeeCount),
      mem.rows[0].company_id,
    ]);
    await query(
      "UPDATE public.onboarding_sessions SET current_step = 'social-media', updated_at = NOW() WHERE user_id = $1",
      [req.auth.userId]
    );
    res.json(await getOnboardingState(req.auth.userId));
  })
);

onboardingRouter.post(
  '/social-links',
  asyncHandler(async (req, res) => {
    const links = Array.isArray(req.body?.links) ? req.body.links : [];
    const mem = await query('SELECT company_id FROM public.company_memberships WHERE user_id = $1 LIMIT 1', [
      req.auth.userId,
    ]);
    if (mem.rows.length === 0) {
      return res.json({ success: false, message: 'Please complete company details first.' });
    }
    const companyId = mem.rows[0].company_id;
    await withTransaction(async (client) => {
      await client.query('DELETE FROM public.company_social_links WHERE company_id = $1', [companyId]);
      for (const link of links) {
        const url = String(link?.profileUrl || link?.url || '').trim();
        const platform = String(link?.platform || '').trim().toLowerCase();
        if (!url || !platform) continue;
        await client.query(
          `INSERT INTO public.company_social_links (id, company_id, platform, profile_url)
           VALUES ($1, $2, $3, $4)`,
          [crypto.randomUUID(), companyId, platform, url]
        );
      }
      await client.query(
        "UPDATE public.onboarding_sessions SET current_step = 'upload-profile-pic', updated_at = NOW() WHERE user_id = $1",
        [req.auth.userId]
      );
    });
    res.json(await getOnboardingState(req.auth.userId));
  })
);

onboardingRouter.post(
  '/profile-pictures',
  asyncHandler(async (req, res) => {
    const { companyLogoUrl, avatarUrl } = req.body || {};
    const mem = await query('SELECT company_id FROM public.company_memberships WHERE user_id = $1 LIMIT 1', [
      req.auth.userId,
    ]);
    if (companyLogoUrl && mem.rows.length > 0) {
      await query('UPDATE public.companies SET logo_url = $1, updated_at = NOW() WHERE id = $2', [
        companyLogoUrl,
        mem.rows[0].company_id,
      ]);
    }
    if (avatarUrl) {
      await query('UPDATE public.profiles SET avatar_url = $1, updated_at = NOW() WHERE id = $2', [
        avatarUrl,
        req.auth.userId,
      ]);
    }
    await query(
      "UPDATE public.onboarding_sessions SET current_step = 'terms', updated_at = NOW() WHERE user_id = $1",
      [req.auth.userId]
    );
    res.json(await getOnboardingState(req.auth.userId));
  })
);

onboardingRouter.post(
  '/advance-to-terms',
  asyncHandler(async (req, res) => {
    await query(
      "UPDATE public.onboarding_sessions SET current_step = 'terms', updated_at = NOW() WHERE user_id = $1",
      [req.auth.userId]
    );
    res.json(await getOnboardingState(req.auth.userId));
  })
);

onboardingRouter.post(
  '/complete',
  asyncHandler(async (req, res) => {
    const mem = await query('SELECT company_id FROM public.company_memberships WHERE user_id = $1 LIMIT 1', [
      req.auth.userId,
    ]);
    const companyId = mem.rows[0]?.company_id || null;

    await withTransaction(async (client) => {
      const termRes = await client.query(
        'SELECT id FROM public.terms_documents ORDER BY published_at DESC NULLS LAST, created_at DESC LIMIT 1'
      );
      if (termRes.rows.length > 0 && companyId) {
        await client.query(
          `INSERT INTO public.terms_acceptances (id, terms_document_id, user_id, company_id, ip_address, user_agent)
           VALUES ($1, $2, $3, $4, $5, $6)
           ON CONFLICT DO NOTHING`,
          [
            crypto.randomUUID(),
            termRes.rows[0].id,
            req.auth.userId,
            companyId,
            req.ip || '127.0.0.1',
            req.headers['user-agent'] || '',
          ]
        );
      }
      await client.query('UPDATE public.profiles SET is_onboarded = TRUE, updated_at = NOW() WHERE id = $1', [
        req.auth.userId,
      ]);
      await client.query(
        `UPDATE public.onboarding_sessions
            SET status = 'completed', current_step = 'terms', completed_at = NOW(), updated_at = NOW()
          WHERE user_id = $1`,
        [req.auth.userId]
      );
    });

    res.json(await getOnboardingState(req.auth.userId));
  })
);
