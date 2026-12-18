// Middleware: checks requests before they reach the protected application logic.
// Runs the redact url for log operation.
function redactUrlForLog(rawUrl) {
  return String(rawUrl || '').replace(
    /([?&](?:token|stream_token|device_key|ticket|key|password)=)[^&]*/gi,
    '$1[REDACTED]'
  );
}




// Runs the not found handler operation.
function notFoundHandler(req, res, next) {
  if (req.path.startsWith('/api')) {
    return res.status(404).json({
      error: `API route not found: ${req.method} ${req.path}`,
    });
  }
  res.redirect('/login');
}




// Runs the error handler operation.
function errorHandler(err, req, res, next) {
  const requestAborted = Boolean(
    req.aborted ||
    (err && (err.type === 'request.aborted' || err.code === 'ECONNABORTED'))
  );
  if (requestAborted) {
    console.warn('[Request Aborted]', {
      receivedBytes: err && Number.isFinite(err.received) ? err.received : null,
      expectedBytes: err && Number.isFinite(err.expected) ? err.expected : null,
      url: redactUrlForLog(req.originalUrl),
      method: req.method,
    });
    if (!req.aborted && !res.destroyed && !res.headersSent) {
      return res.status(400).json({ error: 'Request body was interrupted. Please retry.' });
    }
    return;
  }

  console.error('[Server Error]', {
    message: err.message,
    stack: process.env.NODE_ENV === 'development' ? err.stack : undefined,
    url: redactUrlForLog(req.originalUrl),
    method: req.method,
  });

  const statusCode = err.status || err.statusCode || 500;
  const isServerError = statusCode >= 500;
  const publicMessage = isServerError && process.env.NODE_ENV === 'production'
    ? 'Internal server error occurred.'
    : (err.message || 'Internal server error occurred.');
  res.status(statusCode).json({
    error: publicMessage,
  });
}

module.exports = {
  notFoundHandler,
  errorHandler,
};
