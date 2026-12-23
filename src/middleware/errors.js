export class BusinessError extends Error {
  constructor(message, status = 200) {
    super(message);
    this.name = 'BusinessError';
    this.status = status;
  }
}

export class ForbiddenError extends Error {
  constructor(message = 'You do not have permission to perform this action.') {
    super(message);
    this.name = 'ForbiddenError';
    this.status = 403;
  }
}

export class NotFoundError extends Error {
  constructor(message = 'Resource not found.') {
    super(message);
    this.name = 'NotFoundError';
    this.status = 404;
  }
}

export function asyncHandler(fn) {
  return (req, res, next) => {
    Promise.resolve(fn(req, res, next)).catch(next);
  };
}

export function errorMiddleware(err, req, res, _next) {
  if (err instanceof BusinessError) {
    return res.status(err.status).json({ success: false, message: err.message });
  }
  if (err instanceof ForbiddenError) {
    return res.status(403).json({ success: false, message: err.message });
  }
  if (err instanceof NotFoundError) {
    return res.status(404).json({ success: false, message: err.message });
  }
  if (err?.name === 'ZodError') {
    const msg = err.issues?.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ') || 'Validation failed';
    return res.status(400).json({ success: false, message: msg });
  }
  if (err?.code === 'LIMIT_FILE_SIZE') {
    return res.status(413).json({ success: false, message: 'File exceeds maximum allowed size.' });
  }
  console.error(`[ERROR] ${req.method} ${req.originalUrl}:`, err);
  const status = err.status || 500;
  return res.status(status).json({
    success: false,
    message: status >= 500 ? 'Internal server error.' : err.message,
  });
}
