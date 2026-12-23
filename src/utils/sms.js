import { env } from '../config/env.js';

export function isSmsConfigured() {
  return Boolean(
    env.sms.accountSid &&
      env.sms.authToken &&
      (env.sms.from || env.sms.messagingServiceSid)
  );
}

export async function sendSms(to, body) {
  if (!isSmsConfigured()) {
    if (env.auth.devLogOtp) {
      console.log(`[SMS:DEV] To=${to} Body="${body}"`);
      return { sent: true, dev: true };
    }
    return { sent: false, reason: 'SMS delivery is not configured.' };
  }

  const url = `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(env.sms.accountSid)}/Messages.json`;
  const params = new URLSearchParams({ To: to, Body: body });
  if (env.sms.messagingServiceSid) {
    params.set('MessagingServiceSid', env.sms.messagingServiceSid);
  } else {
    params.set('From', env.sms.from);
  }
  const auth = Buffer.from(`${env.sms.accountSid}:${env.sms.authToken}`).toString('base64');
  const res = await fetch(url, {
    method: 'POST',
    headers: {
      Authorization: `Basic ${auth}`,
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: params.toString(),
  });
  if (!res.ok) {
    const text = await res.text();
    console.error('[SMS] Twilio error:', res.status, text);
    return { sent: false, reason: 'Failed to send SMS message.' };
  }
  return { sent: true };
}
