// Main server: starts the web application and connects browser, API, and device features.
const path = require('path');
const APP_DIR = path.join(__dirname, 'ATTENDANCE SYSTEM');
const BACKEND_DIR = path.join(APP_DIR, 'backend');
const ROOT_ENV_PATH = path.join(__dirname, '.env');
const FRONTEND_DIR = path.join(APP_DIR, 'frontend');
const PAGES_DIR = __dirname;
require('dotenv').config({ path: ROOT_ENV_PATH });
const { formatPHT } = require(path.join(BACKEND_DIR, 'utils', 'time'));
const express = require('express');
const cors = require('cors');
const rateLimit = require('express-rate-limit');

const apiRoutes = require(path.join(BACKEND_DIR, 'routes', 'apiRoutes'));
const { supabase } = require(path.join(BACKEND_DIR, 'config', 'supabase'));
const { notFoundHandler, errorHandler } = require(path.join(BACKEND_DIR, 'middleware', 'errorHandler'));



// Runs the validate production environment operation.
function validateProductionEnvironment() {
  if (process.env.NODE_ENV !== 'production') return;

  const jwtSecret = String(process.env.JWT_SECRET || '');
  if (Buffer.byteLength(jwtSecret, 'utf8') < 32) {
    throw new Error('[Auth Config Error] JWT_SECRET must contain at least 32 characters in production.');
  }
}

validateProductionEnvironment();

const app = express();
const PORT = process.env.PORT || 3000;
app.disable('x-powered-by');
app.set('trust proxy', 1);



// Runs the redact url for log operation.
function redactUrlForLog(rawUrl) {
  return String(rawUrl || '').replace(
    /([?&](?:token|stream_token|device_key|ticket|key|password)=)[^&]*/gi,
    '$1[REDACTED]'
  );
}


app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (req.secure || req.headers['x-forwarded-proto'] === 'https') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  next();
});


app.use((req, res, next) => {
  if (
    process.env.NODE_ENV !== 'production' ||
    req.secure ||
    req.path === '/health' ||
    req.path === '/api/health'
  ) {
    return next();
  }

  let origin;
  try {
    if (process.env.PUBLIC_BASE_URL) {
      const publicUrl = new URL(process.env.PUBLIC_BASE_URL);
      publicUrl.protocol = 'https:';
      origin = publicUrl.origin;
    } else {
      origin = `https://${req.get('host')}`;
    }
  } catch (error) {
    return next(new Error('PUBLIC_BASE_URL must be a valid URL in production.'));
  }
  return res.redirect(308, `${origin}${req.originalUrl}`);
});


const allowedOrigins = (process.env.ALLOWED_ORIGINS || 'http://localhost:3000,http://127.0.0.1:3000,http://localhost:5500,http://127.0.0.1:5500')
  .split(',')
  .map((o) => o.trim())
  .filter(Boolean);

if (allowedOrigins.includes('*')) {
  throw new Error('[CORS Config Error] Wildcard "*" is not allowed in ALLOWED_ORIGINS when credentials are enabled.');
}

app.use((req, res, next) => {
  const requestOrigin = `${req.protocol}://${req.get('host')}`;
  cors({
    origin: (origin, callback) => {

      if (!origin || origin === requestOrigin || allowedOrigins.indexOf(origin) !== -1) {
        return callback(null, true);
      }
      return callback(new Error(`CORS blocked: Origin ${origin} is not allowed.`));
    },
    credentials: true,
    methods: ['GET', 'POST', 'PATCH', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'apikey', 'x-access-token', 'x-session-token', 'x-device-key', 'x-device-id'],
  })(req, res, next);
});


const apiLimiter = rateLimit({
  windowMs: 1 * 60 * 1000,
  max: 300,
  standardHeaders: true,
  legacyHeaders: false,
  skip: (req) => process.env.NODE_ENV === 'test' ||
    (req.path.startsWith('/camera/devices/') && (
      req.path.endsWith('/preview') ||
      req.path.endsWith('/scan') ||
      req.path.endsWith('/command') ||
      req.path.endsWith('/heartbeat') ||
      req.path.endsWith('/status') ||
      req.path.endsWith('/events') ||
      req.path.endsWith('/frames') ||
      req.path.endsWith('/stream') ||
      req.path.endsWith('/frame')
    )) ||
    req.path === '/camera/stream' ||
    req.path === '/camera/frame' ||
    (req.path.startsWith('/fingerprint/devices/') && (
      req.path.endsWith('/command') ||
      req.path.endsWith('/result')
    )) ||
    (req.path.startsWith('/fingerprint/enrollments/') && (
      req.path.endsWith('/progress') ||
      req.path.endsWith('/result')
    )) ||
    req.path === '/fingerprint/attendance/scan',
  message: { error: 'Too many requests. Please slow down and try again shortly.' },
});


const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  skip: (req) => process.env.NODE_ENV === 'test',
  message: {
    error: 'Too many authentication attempts. Account temporarily locked. Please try again after 15 minutes.',
    locked: true,
    retryAfter: 900
  },
});


const scanLimiter = rateLimit({
  windowMs: 1 * 60 * 1000,
  max: 120,
  standardHeaders: true,
  legacyHeaders: false,
  skip: (req) => process.env.NODE_ENV === 'test',
  message: { error: 'Scan rate limit exceeded. Please wait a moment.' },
});


app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));


if (process.env.NODE_ENV !== 'production' && process.env.NODE_ENV !== 'test') {
  app.use((req, res, next) => {
    console.log(`[${formatPHT(new Date(), { hour: 'numeric', minute: '2-digit', second: '2-digit' })} PHT] ${req.method} ${redactUrlForLog(req.originalUrl)}`);
    next();
  });
}


app.use('/css', express.static(path.join(FRONTEND_DIR, 'css')));
app.use('/js', express.static(path.join(FRONTEND_DIR, 'js')));
app.use('/images', express.static(path.join(FRONTEND_DIR, 'images')));



// Handles GET requests for /.
app.get('/', (req, res) => {
  res.sendFile(path.join(PAGES_DIR, 'login.html'));
});


// Handles GET requests for ['/login', '/login.html'].
app.get(['/login', '/login.html'], (req, res) => {
  res.sendFile(path.join(PAGES_DIR, 'login.html'));
});


// Handles GET requests for ['/otp-verification', '/otp-verification.html'].
app.get(['/otp-verification', '/otp-verification.html'], (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.sendFile(path.join(PAGES_DIR, 'otp-verification.html'));
});


// Handles GET requests for ['/admin', '/admin.html'].
app.get(['/admin', '/admin.html'], (req, res) => {
  res.sendFile(path.join(PAGES_DIR, 'admin.html'));
});


// Handles GET requests for ['/teacher', '/teacher.html'].
app.get(['/teacher', '/teacher.html'], (req, res) => {
  res.sendFile(path.join(PAGES_DIR, 'teacher.html'));
});


// Handles GET requests for ['/kiosk', '/kiosk.html'].
app.get(['/kiosk', '/kiosk.html'], (req, res) => {
  res.sendFile(path.join(PAGES_DIR, 'kiosk.html'));
});


// Handles GET requests for ['/reset-password', '/reset-password.html'].
app.get(['/reset-password', '/reset-password.html'], (req, res) => {
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
  res.sendFile(path.join(PAGES_DIR, 'reset-password.html'));
});


app.use('/api', (req, res, next) => {
  req.rateLimiters = { authLimiter, scanLimiter, apiLimiter };
  next();
});
app.use('/api', apiLimiter, apiRoutes);



// Handles GET requests for /health.
app.get('/health', async (req, res) => {
  const now = new Date();
  const { error } = await supabase.from('users').select('id').limit(1);
  if (error) {
    console.error('[Health] Supabase readiness check failed:', error.message);
    return res.status(503).json({
      status: 'unhealthy',
      database: 'unavailable',
      time: now.toISOString(),
      time_zone: 'Asia/Manila',
    });
  }
  res.json({
    status: 'healthy',
    database: 'connected',
    time: now.toISOString(),
    time_zone: 'Asia/Manila',
  });
});


app.use(notFoundHandler);
app.use(errorHandler);


const server = app.listen(PORT, () => {
  console.log('====================================================');
  console.log(' BULACNIN INTEGRATED NATIONAL HIGH SCHOOL');
  console.log(' IoT Attendance Monitoring System — Backend Server');
  console.log('====================================================');
  console.log(`✓ Framework:   Express.js`);
  console.log(`✓ Runtime:     Node.js ${process.version}`);
  console.log(`✓ Database:    Supabase PostgreSQL Cloud`);
  console.log(`✓ Security:    Bcrypt, HMAC Tokens, RBAC, Rate-Limited`);
  console.log(`✓ Server:      ${process.env.PUBLIC_BASE_URL || `listening on port ${PORT}`}`);
  console.log('✓ Login Page:  /login');
  console.log('✓ Admin Page:  /admin');
  console.log('✓ Teacher Page:/teacher');
  console.log('✓ Kiosk Page:  /kiosk');
  console.log('✓ IoT Endpoint:POST /api/attendance/scan');
  console.log('====================================================');

  if (process.env.NODE_ENV !== 'test') {
    setImmediate(() => {
      const warmupStartedAt = Date.now();
      require(path.join(BACKEND_DIR, 'services', 'faceRecognitionService')).ensureModelsLoaded()
        .then(() => {
          console.info(`[FACE] Recognition models warmed in ${Date.now() - warmupStartedAt} ms.`);
        })
        .catch((err) => {
          console.error('[FACE] Recognition model warmup failed; first capture may be slower:', err.message);
        });
    });
  }
});


server.keepAliveTimeout = 15000;
server.headersTimeout = 16000;

module.exports = { app, server };
