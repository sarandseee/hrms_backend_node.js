import { Router } from 'express';
import crypto from 'node:crypto';
import { query } from '../../db/pool.js';
import { asyncHandler } from '../../middleware/errors.js';
import { requireAuth, requireMfa, recordSecurityLog } from '../../middleware/auth.js';
import { hashToken } from '../../utils/jwt.js';
import { promoteSessionMfa } from './authService.js';

// In-memory pairing codes & approval requests (TTL 5 minutes)
const pairings = new Map();
const approvalRequests = new Map();

function cleanup() {
  const now = Date.now();
  for (const [k, v] of pairings) if (v.expiresAt < now) pairings.delete(k);
  for (const [k, v] of approvalRequests) if (v.expiresAt < now) approvalRequests.delete(k);
}

async function getUserMobileDevices(userId) {
  const res = await query("SELECT raw_user_meta_data -> 'mobile_devices' AS devices FROM auth.users WHERE id = $1", [
    userId,
  ]);
  return Array.isArray(res.rows[0]?.devices) ? res.rows[0].devices : [];
}

async function saveUserMobileDevices(userId, devices) {
  await query(
    `UPDATE auth.users
        SET raw_user_meta_data = jsonb_set(COALESCE(raw_user_meta_data, '{}'::jsonb), '{mobile_devices}', $1::jsonb),
            updated_at = NOW()
      WHERE id = $2`,
    [JSON.stringify(devices), userId]
  );
}

export const mobileAuthRouter = Router();

// --- Authenticated web endpoints ---
mobileAuthRouter.get(
  '/resource/mobile/devices',
  requireAuth,
  requireMfa,
  asyncHandler(async (req, res) => {
    const devices = (await getUserMobileDevices(req.auth.userId)).map(({ tokenHash, ...rest }) => rest);
    return res.json({ success: true, devices });
  })
);

mobileAuthRouter.post(
  '/resource/mobile/pairing',
  requireAuth,
  requireMfa,
  asyncHandler(async (req, res) => {
    cleanup();
    const code = String(crypto.randomInt(100000, 999999));
    const expiresAt = Date.now() + 5 * 60 * 1000;
    pairings.set(code, { userId: req.auth.userId, email: req.auth.email, expiresAt });
    return res.json({
      success: true,
      code,
      expiresAt: new Date(expiresAt).toISOString(),
    });
  })
);

mobileAuthRouter.delete(
  '/resource/mobile/devices/:deviceId',
  requireAuth,
  requireMfa,
  asyncHandler(async (req, res) => {
    const devices = await getUserMobileDevices(req.auth.userId);
    const next = devices.filter((d) => d.id !== req.params.deviceId);
    await saveUserMobileDevices(req.auth.userId, next);
    await recordSecurityLog(req.auth.userId, 'mobile_unlinked', 'Unlinked a mobile approval device.');
    return res.json({ success: true });
  })
);

mobileAuthRouter.post(
  '/resource/mobile/test-prompt',
  requireAuth,
  requireMfa,
  asyncHandler(async (req, res) => {
    cleanup();
    const requestId = crypto.randomUUID();
    const expiresAt = Date.now() + 2 * 60 * 1000;
    approvalRequests.set(requestId, {
      id: requestId,
      userId: req.auth.userId,
      type: 'test',
      status: 'pending',
      message: 'Test sign-in approval request',
      createdAt: new Date().toISOString(),
      expiresAt,
    });
    return res.json({ success: true, requestId, expiresAt: new Date(expiresAt).toISOString() });
  })
);

mobileAuthRouter.get(
  '/resource/mobile/test-prompt/:requestId',
  requireAuth,
  asyncHandler(async (req, res) => {
    cleanup();
    const item = approvalRequests.get(req.params.requestId);
    if (!item || item.userId !== req.auth.userId) {
      return res.json({ success: true, status: 'expired' });
    }
    return res.json({ success: true, status: item.status });
  })
);

mobileAuthRouter.post(
  '/resource/mfa/mobile/challenge',
  requireAuth,
  asyncHandler(async (req, res) => {
    cleanup();
    const requestId = crypto.randomUUID();
    const expiresAt = Date.now() + 2 * 60 * 1000;
    approvalRequests.set(requestId, {
      id: requestId,
      userId: req.auth.userId,
      sessionId: req.auth.sessionId,
      type: 'mfa',
      status: 'pending',
      message: `Approve sign-in for ${req.auth.email}`,
      createdAt: new Date().toISOString(),
      expiresAt,
    });
    return res.json({ success: true, requestId, expiresAt: new Date(expiresAt).toISOString() });
  })
);

mobileAuthRouter.get(
  '/resource/mfa/mobile/status/:requestId',
  requireAuth,
  asyncHandler(async (req, res) => {
    cleanup();
    const item = approvalRequests.get(req.params.requestId);
    if (!item || item.userId !== req.auth.userId) {
      return res.json({ success: true, status: 'expired' });
    }
    if (item.status === 'approved') {
      approvalRequests.delete(req.params.requestId);
      const result = await promoteSessionMfa(
        req.auth.userId,
        req.auth.sessionId,
        req.auth.email,
        'mobile_2fa_approved'
      );
      return res.json({ ...result, status: 'approved' });
    }
    return res.json({ success: true, status: item.status });
  })
);

// --- Phone endpoints (device token auth) ---
async function findDeviceByToken(req) {
  const token = String(req.headers['x-device-token'] || req.query?.deviceToken || req.body?.deviceToken || '').trim();
  if (!token) return null;
  const tokenHash = hashToken(token);
  const res = await query(
    `SELECT id, email, raw_user_meta_data -> 'mobile_devices' AS devices
       FROM auth.users
      WHERE raw_user_meta_data -> 'mobile_devices' @> $1::jsonb
      LIMIT 1`,
    [JSON.stringify([{ tokenHash }])]
  );
  if (res.rows.length === 0) return null;
  const devices = Array.isArray(res.rows[0].devices) ? res.rows[0].devices : [];
  const device = devices.find((d) => d.tokenHash === tokenHash);
  if (!device) return null;
  return { userId: res.rows[0].id, email: res.rows[0].email, device, devices };
}

mobileAuthRouter.post(
  '/authentication/mobile/pair',
  asyncHandler(async (req, res) => {
    cleanup();
    const code = String(req.body?.code || '').trim();
    const deviceName = String(req.body?.deviceName || 'Mobile Device').trim().slice(0, 60);
    const entry = pairings.get(code);
    if (!entry) {
      return res.json({ success: false, message: 'Invalid or expired pairing code.' });
    }
    pairings.delete(code);

    const deviceToken = crypto.randomBytes(32).toString('base64url');
    const deviceId = crypto.randomUUID();
    const devices = await getUserMobileDevices(entry.userId);
    devices.push({
      id: deviceId,
      name: deviceName,
      tokenHash: hashToken(deviceToken),
      linkedAt: new Date().toISOString(),
    });
    await saveUserMobileDevices(entry.userId, devices);
    await recordSecurityLog(entry.userId, 'mobile_linked', `Linked mobile device "${deviceName}".`);

    return res.json({
      success: true,
      deviceId,
      deviceToken,
      deviceName,
      email: entry.email,
    });
  })
);

mobileAuthRouter.get(
  '/authentication/mobile/requests',
  asyncHandler(async (req, res) => {
    cleanup();
    const found = await findDeviceByToken(req);
    if (!found) return res.status(401).json({ success: false, message: 'Device not linked.' });
    const list = [];
    for (const item of approvalRequests.values()) {
      if (item.userId === found.userId && item.status === 'pending') {
        list.push({
          id: item.id,
          type: item.type,
          message: item.message,
          createdAt: item.createdAt,
          expiresAt: new Date(item.expiresAt).toISOString(),
        });
      }
    }
    return res.json({ success: true, requests: list, deviceName: found.device.name, email: found.email });
  })
);

mobileAuthRouter.post(
  '/authentication/mobile/requests/:requestId/approve',
  asyncHandler(async (req, res) => {
    cleanup();
    const found = await findDeviceByToken(req);
    if (!found) return res.status(401).json({ success: false, message: 'Device not linked.' });
    const item = approvalRequests.get(req.params.requestId);
    if (!item || item.userId !== found.userId) {
      return res.json({ success: false, message: 'Request expired or not found.' });
    }
    item.status = 'approved';
    return res.json({ success: true, status: 'approved' });
  })
);

mobileAuthRouter.post(
  '/authentication/mobile/requests/:requestId/deny',
  asyncHandler(async (req, res) => {
    cleanup();
    const found = await findDeviceByToken(req);
    if (!found) return res.status(401).json({ success: false, message: 'Device not linked.' });
    const item = approvalRequests.get(req.params.requestId);
    if (!item || item.userId !== found.userId) {
      return res.json({ success: false, message: 'Request expired or not found.' });
    }
    item.status = 'denied';
    return res.json({ success: true, status: 'denied' });
  })
);

mobileAuthRouter.post(
  '/authentication/mobile/unlink',
  asyncHandler(async (req, res) => {
    const found = await findDeviceByToken(req);
    if (!found) return res.json({ success: true });
    const next = found.devices.filter((d) => d.id !== found.device.id);
    await saveUserMobileDevices(found.userId, next);
    return res.json({ success: true });
  })
);
