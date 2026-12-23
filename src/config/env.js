import 'dotenv/config';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '../..');

function parseList(val, fallback = []) {
  if (!val) return fallback;
  return val
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

export const env = {
  port: Number(process.env.PORT || 8010),
  nodeEnv: process.env.NODE_ENV || 'development',
  corsOrigins: parseList(process.env.CORS_ORIGINS, [
    'http://localhost:4300',
    'http://localhost:5173',
  ]),
  appUrl: (process.env.APP_URL || 'http://localhost:4300').replace(/\/+$/, ''),

  db: {
    host: process.env.DB_HOST || 'localhost',
    port: Number(process.env.DB_PORT || 5432),
    database: process.env.DB_NAME || 'hrms_22_11_2026',
    user: process.env.DB_USER || process.env.USER || 'postgres',
    password: process.env.DB_PASSWORD || undefined,
    max: Number(process.env.DB_POOL_MAX || 20),
  },

  jwt: {
    issuer: process.env.JWT_ISSUER || 'http://localhost:8010',
    accessTokenMinutes: Number(process.env.ACCESS_TOKEN_MINUTES || 60),
    refreshTokenDays: Number(process.env.REFRESH_TOKEN_DAYS || 30),
    keyDir: process.env.JWT_KEY_DIR
      ? path.resolve(rootDir, process.env.JWT_KEY_DIR)
      : path.join(rootDir, '.keys'),
  },

  auth: {
    otpMinutes: Number(process.env.OTP_MINUTES || 10),
    otpResendSeconds: Number(process.env.OTP_RESEND_SECONDS || 60),
    otpMaxAttempts: Number(process.env.OTP_MAX_ATTEMPTS || 5),
    devLogOtp: String(process.env.DEV_LOG_OTP || 'true').toLowerCase() === 'true',
    recoveryPepper: process.env.RECOVERY_PEPPER || 'change-me-xentra-pepper',
    googleClientId: process.env.GOOGLE_CLIENT_ID || '',
    webauthnRpId: process.env.WEBAUTHN_RP_ID || 'localhost',
    webauthnRpName: process.env.WEBAUTHN_RP_NAME || 'Xentra People',
    webauthnOrigins: parseList(process.env.WEBAUTHN_ORIGINS, [
      'http://localhost:4300',
      'http://localhost:5173',
    ]),
  },

  mail: {
    host: process.env.SMTP_HOST || '',
    port: Number(process.env.SMTP_PORT || 587),
    user: process.env.SMTP_USER || '',
    pass: process.env.SMTP_PASS || '',
    senderEmail: process.env.MAIL_SENDER_EMAIL || 'enquiry@dortasia.com',
    senderName: process.env.MAIL_SENDER_NAME || 'Xentra People',
    supportAdminEmail: process.env.SUPPORT_ADMIN_EMAIL || 'enquiry@dortasia.com',
    supportTrustedDomains: parseList(process.env.SUPPORT_TRUSTED_DOMAINS, ['dortasia.com']),
  },

  sms: {
    accountSid: process.env.TWILIO_ACCOUNT_SID || '',
    authToken: process.env.TWILIO_AUTH_TOKEN || '',
    from: process.env.TWILIO_FROM || '',
    messagingServiceSid: process.env.TWILIO_MESSAGING_SERVICE_SID || '',
  },

  storage: {
    root: process.env.STORAGE_ROOT
      ? path.resolve(rootDir, process.env.STORAGE_ROOT)
      : path.join(rootDir, 'storage_data'),
    publicBaseUrl: (
      process.env.STORAGE_PUBLIC_BASE_URL ||
      `http://localhost:${process.env.PORT || 8010}/api/v1/hrms/files/public`
    ).replace(/\/+$/, ''),
    signingSecret: process.env.STORAGE_SIGNING_SECRET || '',
    signedBaseUrl: (
      process.env.STORAGE_SIGNED_BASE_URL ||
      `http://localhost:${process.env.PORT || 8010}/api/v1/hrms/departments/files/signed`
    ).replace(/\/+$/, ''),
  },

  crypto: {
    encryptionKey: process.env.ENCRYPTION_KEY || '',
    blindIndexKey: process.env.BLIND_INDEX_KEY || '',
  },

  sqlScriptsDir: path.resolve(rootDir, '../hrms_backend/db-scripts'),
};
