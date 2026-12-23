-- ============================================================================
-- Xentra People HRMS v2.0 Blueprint Schema Extensions (idempotent)
-- Supports both Web (React) and Mobile (React Native) via shared Node/Express API
-- ============================================================================

-- 1. Account lifecycle columns on employee_logins
ALTER TABLE public.employee_logins
  ADD COLUMN IF NOT EXISTS deactivated_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS activated_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT FALSE;

-- 2. Unified server-side audit log (immutable append-only)
CREATE TABLE IF NOT EXISTS public.audit_events (
  id UUID PRIMARY KEY,
  company_id UUID NOT NULL,
  actor_user_id UUID,
  actor_role TEXT,
  entity_type TEXT NOT NULL,
  entity_id TEXT,
  action TEXT NOT NULL,
  old_value JSONB,
  new_value JSONB,
  reason TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_audit_events_company_time ON public.audit_events (company_id, created_at DESC);

-- 3. HR-authorised password reset requests (PDF p.3)
CREATE TABLE IF NOT EXISTS public.password_reset_requests (
  id UUID PRIMARY KEY,
  company_id UUID,
  user_id UUID,
  employee_id TEXT,
  email TEXT NOT NULL,
  reason TEXT,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'approved', 'rejected', 'completed', 'expired')),
  token_hash TEXT,
  token_expires_at TIMESTAMPTZ,
  requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  decided_by UUID,
  decided_at TIMESTAMPTZ,
  decision_note TEXT,
  completed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_pwd_reset_company_status ON public.password_reset_requests (company_id, status);

-- 4. Private authenticated file registry (PDF p.4, p.12, p.16)
CREATE TABLE IF NOT EXISTS public.private_files (
  id UUID PRIMARY KEY,
  company_id UUID NOT NULL,
  owner_employee_id TEXT,
  category TEXT NOT NULL DEFAULT 'document',
  file_name TEXT NOT NULL,
  storage_path TEXT NOT NULL,
  mime_type TEXT,
  file_size BIGINT DEFAULT 0,
  released_to_employee BOOLEAN NOT NULL DEFAULT FALSE,
  uploaded_by UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_private_files_company_owner ON public.private_files (company_id, owner_employee_id);

-- 5. Employee profile change requests requiring HR approval (PDF p.4)
CREATE TABLE IF NOT EXISTS public.profile_change_requests (
  id UUID PRIMARY KEY,
  company_id UUID NOT NULL,
  employee_id TEXT NOT NULL,
  requested_by_user_id UUID,
  category TEXT NOT NULL DEFAULT 'contact',
  field_name TEXT NOT NULL,
  old_value TEXT,
  new_value TEXT,
  evidence_file_id UUID,
  effective_date DATE,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
  reviewed_by UUID,
  reviewed_at TIMESTAMPTZ,
  review_note TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_profile_changes_company_status ON public.profile_change_requests (company_id, status);

-- 6. Extend attendance_sites & attendance_site_members for multi-site GPS / Manual mode (PDF p.5)
ALTER TABLE public.attendance_sites
  ADD COLUMN IF NOT EXISTS attendance_mode TEXT NOT NULL DEFAULT 'GPS',
  ADD COLUMN IF NOT EXISTS timezone TEXT NOT NULL DEFAULT 'Asia/Singapore',
  ADD COLUMN IF NOT EXISTS grace_period_minutes INT NOT NULL DEFAULT 15,
  ADD COLUMN IF NOT EXISTS effective_from DATE,
  ADD COLUMN IF NOT EXISTS effective_to DATE,
  ADD COLUMN IF NOT EXISTS project_code TEXT,
  ADD COLUMN IF NOT EXISTS client_name TEXT;

ALTER TABLE public.attendance_site_members
  ADD COLUMN IF NOT EXISTS effective_from DATE,
  ADD COLUMN IF NOT EXISTS effective_to DATE;

-- 7. Immutable multi-site & offline-sync attendance events (PDF p.5, p.6, p.17)
CREATE TABLE IF NOT EXISTS public.attendance_events (
  id UUID PRIMARY KEY,
  company_id UUID NOT NULL,
  employee_id TEXT NOT NULL,
  site_id UUID,
  site_name TEXT,
  event_id TEXT NOT NULL UNIQUE,
  work_date DATE NOT NULL,
  mode TEXT NOT NULL DEFAULT 'GPS' CHECK (mode IN ('GPS', 'MANUAL')),
  event_type TEXT NOT NULL DEFAULT 'CLOCK_IN' CHECK (event_type IN ('CLOCK_IN', 'CLOCK_OUT', 'MANUAL_ENTRY')),
  device_captured_at TIMESTAMPTZ,
  server_received_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  clock_in_at TIMESTAMPTZ,
  clock_out_at TIMESTAMPTZ,
  in_latitude DOUBLE PRECISION,
  in_longitude DOUBLE PRECISION,
  out_latitude DOUBLE PRECISION,
  out_longitude DOUBLE PRECISION,
  break_minutes INT NOT NULL DEFAULT 0,
  declared_hours NUMERIC(8,2),
  certified_hours NUMERIC(8,2),
  approved_hours NUMERIC(8,2),
  evidence_file_id UUID,
  source TEXT NOT NULL DEFAULT 'WEB',
  verification_status TEXT NOT NULL DEFAULT 'accepted'
    CHECK (verification_status IN ('accepted', 'needs_review', 'supervisor_pending', 'hr_pending', 'approved', 'rejected', 'returned', 'locked')),
  flag_reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
  raw_payload JSONB,
  certified_by UUID,
  certified_at TIMESTAMPTZ,
  certification_note TEXT,
  approved_by UUID,
  approved_at TIMESTAMPTZ,
  approval_note TEXT,
  revision INT NOT NULL DEFAULT 1,
  is_locked BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_att_events_company_date ON public.attendance_events (company_id, work_date DESC);
CREATE INDEX IF NOT EXISTS idx_att_events_emp_date ON public.attendance_events (company_id, employee_id, work_date DESC);

-- 8. Attendance correction requests (original GPS events remain immutable) (PDF p.5, p.10)
CREATE TABLE IF NOT EXISTS public.attendance_correction_requests (
  id UUID PRIMARY KEY,
  company_id UUID NOT NULL,
  employee_id TEXT NOT NULL,
  attendance_event_id UUID,
  site_id UUID,
  work_date DATE NOT NULL,
  requested_clock_in TIMESTAMPTZ,
  requested_clock_out TIMESTAMPTZ,
  requested_hours NUMERIC(8,2),
  reason TEXT NOT NULL,
  evidence_file_id UUID,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
  reviewed_by UUID,
  reviewed_at TIMESTAMPTZ,
  review_note TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 9. External client supervisor scoped access (PDF p.7)
CREATE TABLE IF NOT EXISTS public.external_supervisor_scopes (
  id UUID PRIMARY KEY,
  company_id UUID NOT NULL,
  user_id UUID NOT NULL,
  supervisor_name TEXT,
  supervisor_email TEXT,
  client_name TEXT NOT NULL,
  project_code TEXT,
  site_id UUID,
  assigned_worker_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
  valid_from DATE NOT NULL DEFAULT CURRENT_DATE,
  valid_to DATE,
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  created_by UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ext_sup_user ON public.external_supervisor_scopes (user_id, is_active);

-- 10. Monthly timesheets & post-lock amendments (PDF p.8)
CREATE TABLE IF NOT EXISTS public.monthly_timesheets (
  id UUID PRIMARY KEY,
  company_id UUID NOT NULL,
  employee_id TEXT NOT NULL,
  period_month TEXT NOT NULL,
  total_normal_hours NUMERIC(8,2) NOT NULL DEFAULT 0,
  total_ot_hours NUMERIC(8,2) NOT NULL DEFAULT 0,
  total_leave_days NUMERIC(6,2) NOT NULL DEFAULT 0,
  total_declared_hours NUMERIC(8,2) NOT NULL DEFAULT 0,
  total_certified_hours NUMERIC(8,2) NOT NULL DEFAULT 0,
  total_approved_hours NUMERIC(8,2) NOT NULL DEFAULT 0,
  site_breakdown JSONB NOT NULL DEFAULT '[]'::jsonb,
  exceptions_count INT NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'draft'
    CHECK (status IN ('draft', 'submitted', 'supervisor_certified', 'hr_approved', 'returned', 'payroll_locked')),
  submitted_at TIMESTAMPTZ,
  certified_by UUID,
  certified_at TIMESTAMPTZ,
  approved_by UUID,
  approved_at TIMESTAMPTZ,
  locked_by UUID,
  locked_at TIMESTAMPTZ,
  return_reason TEXT,
  version INT NOT NULL DEFAULT 1,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (company_id, employee_id, period_month)
);

CREATE TABLE IF NOT EXISTS public.timesheet_amendments (
  id UUID PRIMARY KEY,
  company_id UUID NOT NULL,
  timesheet_id UUID NOT NULL REFERENCES public.monthly_timesheets(id) ON DELETE CASCADE,
  old_totals JSONB NOT NULL,
  new_totals JSONB NOT NULL,
  reason TEXT NOT NULL,
  amended_by UUID,
  version INT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 11. Leave policies, balances, normal & emergency leave (PDF p.9, p.10)
CREATE TABLE IF NOT EXISTS public.leave_policies (
  id UUID PRIMARY KEY,
  company_id UUID NOT NULL,
  category TEXT NOT NULL DEFAULT 'default',
  leave_type TEXT NOT NULL,
  annual_days NUMERIC(6,2) NOT NULL DEFAULT 14,
  effective_from DATE NOT NULL DEFAULT CURRENT_DATE,
  is_statutory_min BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (company_id, category, leave_type)
);

CREATE TABLE IF NOT EXISTS public.employee_leave_balances (
  id UUID PRIMARY KEY,
  company_id UUID NOT NULL,
  employee_id TEXT NOT NULL,
  year INT NOT NULL,
  leave_type TEXT NOT NULL,
  entitlement_days NUMERIC(6,2) NOT NULL DEFAULT 14,
  taken_days NUMERIC(6,2) NOT NULL DEFAULT 0,
  pending_days NUMERIC(6,2) NOT NULL DEFAULT 0,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (company_id, employee_id, year, leave_type)
);

CREATE TABLE IF NOT EXISTS public.leave_requests (
  id UUID PRIMARY KEY,
  company_id UUID NOT NULL,
  employee_id TEXT NOT NULL,
  leave_type TEXT NOT NULL,
  is_emergency BOOLEAN NOT NULL DEFAULT FALSE,
  start_date DATE NOT NULL,
  end_date DATE NOT NULL,
  total_days NUMERIC(6,2) NOT NULL,
  annual_deducted_days NUMERIC(6,2) NOT NULL DEFAULT 0,
  excess_days NUMERIC(6,2) NOT NULL DEFAULT 0,
  excess_treatment TEXT NOT NULL DEFAULT 'none' CHECK (excess_treatment IN ('none', 'pending_hr', 'paid', 'unpaid')),
  reason TEXT,
  evidence_file_id UUID,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected', 'cancelled')),
  cancellation_requested BOOLEAN NOT NULL DEFAULT FALSE,
  cancellation_reason TEXT,
  reviewed_by UUID,
  reviewed_at TIMESTAMPTZ,
  review_note TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_leave_req_company_status ON public.leave_requests (company_id, status);

-- 12. Payroll runs, audited manual overrides, partial salary payments (PDF p.12, p.13)
CREATE TABLE IF NOT EXISTS public.payroll_runs (
  id UUID PRIMARY KEY,
  company_id UUID NOT NULL,
  period_month TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'calculated', 'approved', 'released', 'locked')),
  version INT NOT NULL DEFAULT 1,
  created_by UUID,
  approved_by UUID,
  approved_at TIMESTAMPTZ,
  released_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (company_id, period_month)
);

CREATE TABLE IF NOT EXISTS public.payroll_items (
  id UUID PRIMARY KEY,
  company_id UUID NOT NULL,
  payroll_run_id UUID NOT NULL REFERENCES public.payroll_runs(id) ON DELETE CASCADE,
  employee_id TEXT NOT NULL,
  period_month TEXT NOT NULL,
  basic_salary NUMERIC(12,2) NOT NULL DEFAULT 0,
  normal_hours NUMERIC(8,2) NOT NULL DEFAULT 0,
  ot_hours NUMERIC(8,2) NOT NULL DEFAULT 0,
  ot_pay NUMERIC(12,2) NOT NULL DEFAULT 0,
  unpaid_leave_days NUMERIC(6,2) NOT NULL DEFAULT 0,
  unpaid_leave_deduction NUMERIC(12,2) NOT NULL DEFAULT 0,
  allowances NUMERIC(12,2) NOT NULL DEFAULT 0,
  employee_deductions NUMERIC(12,2) NOT NULL DEFAULT 0,
  reimbursements NUMERIC(12,2) NOT NULL DEFAULT 0,
  employer_cpf NUMERIC(12,2) NOT NULL DEFAULT 0,
  employer_sdl NUMERIC(12,2) NOT NULL DEFAULT 0,
  calculated_net NUMERIC(12,2) NOT NULL DEFAULT 0,
  override_amount NUMERIC(12,2),
  override_reason TEXT,
  override_by UUID,
  override_at TIMESTAMPTZ,
  net_payable NUMERIC(12,2) NOT NULL DEFAULT 0,
  paid_amount NUMERIC(12,2) NOT NULL DEFAULT 0,
  outstanding_balance NUMERIC(12,2) NOT NULL DEFAULT 0,
  payment_status TEXT NOT NULL DEFAULT 'unpaid' CHECK (payment_status IN ('unpaid', 'partial', 'paid')),
  payslip_released BOOLEAN NOT NULL DEFAULT FALSE,
  payslip_released_at TIMESTAMPTZ,
  payslip_file_id UUID,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (payroll_run_id, employee_id)
);

CREATE TABLE IF NOT EXISTS public.payroll_payments (
  id UUID PRIMARY KEY,
  company_id UUID NOT NULL,
  payroll_item_id UUID NOT NULL REFERENCES public.payroll_items(id) ON DELETE CASCADE,
  amount NUMERIC(12,2) NOT NULL CHECK (amount > 0),
  payment_date DATE NOT NULL DEFAULT CURRENT_DATE,
  payment_reference TEXT,
  notes TEXT,
  recorded_by UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 13. Claims / reimbursements (PDF p.14)
CREATE TABLE IF NOT EXISTS public.expense_claims (
  id UUID PRIMARY KEY,
  company_id UUID NOT NULL,
  employee_id TEXT NOT NULL,
  submitted_by_user_id UUID,
  category TEXT NOT NULL,
  amount NUMERIC(12,2) NOT NULL CHECK (amount > 0),
  currency TEXT NOT NULL DEFAULT 'SGD',
  project_code TEXT,
  description TEXT,
  receipt_file_id UUID,
  claim_date DATE NOT NULL DEFAULT CURRENT_DATE,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected', 'paid')),
  reviewed_by UUID,
  reviewed_at TIMESTAMPTZ,
  review_note TEXT,
  payment_reference TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 14. Career progression (PDF p.14)
CREATE TABLE IF NOT EXISTS public.career_progressions (
  id UUID PRIMARY KEY,
  company_id UUID NOT NULL,
  employee_id TEXT NOT NULL,
  old_designation TEXT,
  new_designation TEXT,
  old_salary NUMERIC(12,2),
  new_salary NUMERIC(12,2),
  effective_date DATE NOT NULL,
  letter_file_id UUID,
  status TEXT NOT NULL DEFAULT 'draft'
    CHECK (status IN ('draft', 'pending_management', 'approved', 'released', 'rejected')),
  initiated_by UUID,
  approved_by UUID,
  released_by UUID,
  released_at TIMESTAMPTZ,
  version INT NOT NULL DEFAULT 1,
  notes TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 15. Paynote commercial data exchange log (PDF p.11, p.15)
CREATE TABLE IF NOT EXISTS public.paynote_sync_log (
  id UUID PRIMARY KEY,
  company_id UUID NOT NULL,
  source_type TEXT NOT NULL CHECK (source_type IN ('timesheet', 'payroll', 'payment', 'correction', 'worker_mapping')),
  source_id TEXT NOT NULL,
  revision INT NOT NULL DEFAULT 1,
  payload JSONB NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'synced', 'failed')),
  error_message TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
