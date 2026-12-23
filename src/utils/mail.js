import nodemailer from 'nodemailer';
import { env } from '../config/env.js';

let transporter = null;

function getTransporter() {
  if (!env.mail.host || !env.mail.user || !env.mail.pass) {
    return null;
  }
  if (!transporter) {
    transporter = nodemailer.createTransport({
      host: env.mail.host,
      port: env.mail.port,
      secure: env.mail.port === 465,
      auth: {
        user: env.mail.user,
        pass: env.mail.pass,
      },
    });
  }
  return transporter;
}

export async function sendMail({ to, cc, subject, html, text, fromEmail, fromName, replyTo }) {
  const tx = getTransporter();
  if (!tx) {
    if (env.auth.devLogOtp) {
      console.log(`[MAIL:DEV] To=${Array.isArray(to) ? to.join(',') : to} Subject="${subject}"`);
      if (text) console.log(`[MAIL:DEV] Body:\n${text}`);
      return { sent: true, dev: true };
    }
    console.warn(`[MAIL] SMTP not configured; skipped mail to ${to}`);
    return { sent: false, reason: 'SMTP not configured' };
  }

  const from = `${fromName || env.mail.senderName} <${fromEmail || env.mail.senderEmail}>`;
  const info = await tx.sendMail({
    from,
    to,
    cc,
    replyTo,
    subject,
    html,
    text,
  });
  return { sent: true, messageId: info.messageId };
}

export function buildOtpEmailHtml({ code, purpose, expiresMinutes = 10 }) {
  const label =
    purpose === 'signup'
      ? 'Verify your email address'
      : purpose === 'recovery'
      ? 'Reset your password'
      : purpose === 'backup-email'
      ? 'Verify your backup email'
      : 'Your sign-in verification code';

  return `
  <div style="font-family:Inter,Arial,sans-serif;max-width:480px;margin:0 auto;padding:32px;background:#ffffff;border:1px solid #e5e7eb;border-radius:16px;">
    <h2 style="margin:0 0 8px;color:#111827;font-size:20px;">${label}</h2>
    <p style="margin:0 0 24px;color:#6b7280;font-size:14px;">Enter the 6-digit code below. It expires in ${expiresMinutes} minutes.</p>
    <div style="background:#f3f4f6;border-radius:12px;padding:18px;text-align:center;font-size:32px;font-weight:700;letter-spacing:8px;color:#007aff;">${code}</div>
    <p style="margin:24px 0 0;color:#9ca3af;font-size:12px;">If you didn't request this code, you can safely ignore this email.</p>
  </div>`;
}
