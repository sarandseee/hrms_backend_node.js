import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import compression from 'compression';
import rateLimit from 'express-rate-limit';
import { env } from './config/env.js';
import { pool } from './db/pool.js';
import { errorMiddleware } from './middleware/errors.js';

import { jwksRouter, authPublicRouter, authResourceRouter } from './modules/auth/authRoutes.js';
import { totpRouter } from './modules/auth/totpRoutes.js';
import { passkeyPublicRouter, passkeyResourceRouter } from './modules/auth/passkeyRoutes.js';
import { mobileAuthRouter } from './modules/auth/mobileAuthRoutes.js';
import { securitySettingsRouter, sessionRouter, recoveryRouter } from './modules/auth/securitySettingsRoutes.js';

import { onboardingRouter } from './modules/hrms/onboardingRoutes.js';
import { homeRouter } from './modules/hrms/homeRoutes.js';
import { employeesRouter } from './modules/hrms/employeesRoutes.js';
import { departmentsRouter } from './modules/hrms/departmentsRoutes.js';
import { attendanceRouter, mobileServiceRouter } from './modules/hrms/attendanceRoutes.js';
import { settingsRouter, sitesRouter } from './modules/hrms/settingsRoutes.js';
import {
  notificationsRouter,
  employeeAlertsRouter,
  supportRouter,
  feedbackRouter,
  filesRouter,
} from './modules/hrms/supportAndNotifyRoutes.js';

import {
  publicResetRequestRouter,
  lifecycleRouter,
  contractRouter,
} from './modules/v2/lifecycleRoutes.js';
import {
  privateFilesRouter,
  profileRequestsRouter,
} from './modules/v2/profileRequestsRoutes.js';
import {
  attendanceV2Router,
  supervisorRouter,
} from './modules/v2/attendanceV2Routes.js';
import {
  timesheetRouter,
  leaveRouter,
} from './modules/v2/timesheetLeaveRoutes.js';
import {
  payrollRouter,
  claimsRouter,
  careerRouter,
  intelligenceRouter,
  paynoteRouter,
} from './modules/v2/payrollExtendedRoutes.js';

const app = express();

app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
app.use(compression());
app.use(
  cors({
    origin: (origin, cb) => {
      if (!origin) return cb(null, true);
      if (env.corsOrigins.includes(origin)) return cb(null, true);
      if (/^http:\/\/(192\.168|10|172\.(1[6-9]|2\d|3[01]))\.[\d.]+:(4300|5173)$/.test(origin)) {
        return cb(null, true);
      }
      return cb(null, false);
    },
    credentials: true,
  })
);
app.use(express.json({ limit: '15mb' }));
app.use(express.urlencoded({ extended: true, limit: '15mb' }));

// Mild rate limit on public auth routes
app.use(
  '/api/v1/auth/authentication',
  rateLimit({
    windowMs: 60 * 1000,
    max: 120,
    standardHeaders: true,
    legacyHeaders: false,
  })
);

// Health check
app.get('/health', async (_req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ status: 'UP', service: 'hrms-backend-node', db: 'connected' });
  } catch (err) {
    res.status(503).json({ status: 'DOWN', db: err.message });
  }
});

// JWKS
app.use('/', jwksRouter);

// Auth API (replaces jwtauth-service)
app.use('/api/v1/auth/authentication', authPublicRouter);
app.use('/api/v1/auth/authentication/passkey', passkeyPublicRouter);
app.use('/api/v1/auth/recovery', recoveryRouter);
app.use('/api/v1/auth/resource', authResourceRouter);
app.use('/api/v1/auth/resource/totp', totpRouter);
app.use('/api/v1/auth/resource/passkeys', passkeyResourceRouter);
app.use('/api/v1/auth/resource/security', securitySettingsRouter);
app.use('/api/v1/auth/resource', sessionRouter);
app.use('/api/v1/auth', mobileAuthRouter);

// HRMS API (replaces hrms-service)
app.use('/api/v1/hrms/onboarding', onboardingRouter);
app.use('/api/v1/hrms/home', homeRouter);
app.use('/api/v1/hrms/employees', employeesRouter);
app.use('/api/v1/hrms/departments', departmentsRouter);
app.use('/api/v1/hrms/attendance', attendanceRouter);
app.use('/api/v1/hrms/settings', settingsRouter);
app.use('/api/v1/hrms/sites', sitesRouter);
app.use('/api/v1/hrms/notifications', notificationsRouter);
app.use('/api/v1/hrms/employee-alerts', employeeAlertsRouter);
app.use('/api/v1/hrms/support', supportRouter);
app.use('/api/v1/hrms/feedback', feedbackRouter);
app.use('/api/v1/hrms/files', filesRouter);

// Mobile Service API (replaces mobile-service)
app.use('/api/v1/mobile', mobileServiceRouter);

// v2.0 Blueprint APIs (shared by Web + React Native Mobile)
app.use('/api/v1/v2', contractRouter);
app.use('/api/v1/auth', publicResetRequestRouter);
app.use('/api/v1/hrms/lifecycle', lifecycleRouter);
app.use('/api/v1/hrms/private-files', privateFilesRouter);
app.use('/api/v1/hrms/profile-requests', profileRequestsRouter);
app.use('/api/v1/hrms/v2/attendance', attendanceV2Router);
app.use('/api/v1/mobile/v2/attendance', attendanceV2Router);
app.use('/api/v1/hrms/supervisors', supervisorRouter);
app.use('/api/v1/hrms/timesheets', timesheetRouter);
app.use('/api/v1/hrms/leave', leaveRouter);
app.use('/api/v1/hrms/payroll', payrollRouter);
app.use('/api/v1/hrms/claims', claimsRouter);
app.use('/api/v1/hrms/career', careerRouter);
app.use('/api/v1/hrms/intelligence', intelligenceRouter);
app.use('/api/v1/hrms/paynote', paynoteRouter);

app.use((_req, res) => {
  res.status(404).json({ success: false, message: 'Endpoint not found.' });
});

app.use(errorMiddleware);

const server = app.listen(env.port, () => {
  console.log(`Xentra People Node/Express backend running at http://localhost:${env.port}`);
  console.log(`PostgreSQL target: ${env.db.user}@${env.db.host}:${env.db.port}/${env.db.database}`);
});

function shutdown() {
  console.log('Shutting down gracefully...');
  server.close(async () => {
    await pool.end();
    process.exit(0);
  });
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
