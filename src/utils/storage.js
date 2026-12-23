import fs from 'node:fs/promises';
import path from 'node:path';
import { env } from '../config/env.js';

export const ALLOWED_UPLOAD_SCOPES = new Set([
  'company-logo',
  'profile-avatar',
  'employee-avatar',
  'employee-document',
  'department-file',
  'support-attachment',
  'export',
]);

export function sanitizeSegment(seg) {
  return String(seg || '')
    .replace(/[^a-zA-Z0-9._-]/g, '_')
    .replace(/\.{2,}/g, '_')
    .slice(0, 120);
}

export function resolveSafeStoragePath(relPath) {
  const cleanRel = String(relPath || '')
    .replace(/^\/+/, '')
    .replace(/\\/g, '/');
  const full = path.resolve(env.storage.root, cleanRel);
  const root = path.resolve(env.storage.root);
  if (!full.startsWith(root + path.sep) && full !== root) {
    const err = new Error('Invalid storage path');
    err.status = 400;
    throw err;
  }
  return { full, rel: cleanRel };
}

export async function saveStorageFile(relPath, buffer) {
  const { full, rel } = resolveSafeStoragePath(relPath);
  await fs.mkdir(path.dirname(full), { recursive: true });
  await fs.writeFile(full, buffer);
  return {
    path: rel,
    fullPath: full,
    publicUrl: `${env.storage.publicBaseUrl}/${rel}`,
  };
}

export async function readStorageFile(relPath) {
  const { full } = resolveSafeStoragePath(relPath);
  return fs.readFile(full);
}

export async function deleteStorageFile(relPath) {
  try {
    const { full } = resolveSafeStoragePath(relPath);
    await fs.unlink(full);
    return true;
  } catch {
    return false;
  }
}

export async function storageFileExists(relPath) {
  try {
    const { full } = resolveSafeStoragePath(relPath);
    await fs.access(full);
    return true;
  } catch {
    return false;
  }
}

export function contentTypeFromName(filename = '') {
  const ext = path.extname(filename).toLowerCase();
  const map = {
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.gif': 'image/gif',
    '.webp': 'image/webp',
    '.svg': 'image/svg+xml',
    '.pdf': 'application/pdf',
    '.txt': 'text/plain; charset=utf-8',
    '.csv': 'text/csv; charset=utf-8',
    '.json': 'application/json',
    '.doc': 'application/msword',
    '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    '.xls': 'application/vnd.ms-excel',
    '.xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    '.zip': 'application/zip',
  };
  return map[ext] || 'application/octet-stream';
}
