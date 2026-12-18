// API routes: maps web and device requests to their controller operations.
const express = require('express');
const router = express.Router();
const rateLimit = require('express-rate-limit');

const {
  authenticateToken,
  requireAuth,
  requireAdmin,
  requireTeacher,
  requireTeacherOnly,
} = require('../middleware/auth');

const authController = require('../../controllers/authController');
const attendanceController = require('../../controllers/attendanceController');
const dashboardController = require('../../controllers/dashboardController');
const studentController = require('../../controllers/studentController');
const sectionController = require('../../controllers/sectionController');
const userController = require('../../controllers/userController');
const scheduleController = require('../../controllers/scheduleController');
const reportController = require('../../controllers/reportController');
const logController = require('../../controllers/logController');
const archiveController = require('../../controllers/archiveController');
const fingerprintController = require('../../controllers/fingerprintController');
const deviceController = require('../../controllers/deviceController');
const cameraController = require('../../controllers/cameraController');
const fingerprintDeviceAuth = require('../middleware/fingerprintDeviceAuth');


const authLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  skip: () => process.env.NODE_ENV === 'test',
  message: {
    error: 'Too many authentication attempts. Account temporarily locked. Please try again after 60 seconds.',
    locked: true,
    retryAfter: 60
  },
});

const scanLimiter = rateLimit({
  windowMs: 1 * 60 * 1000,
  max: 240,
  standardHeaders: true,
  legacyHeaders: false,
  skip: () => process.env.NODE_ENV === 'test',
  message: { error: 'Scan rate limit exceeded. Please wait a moment.' },
});

const activityLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 1200,
  standardHeaders: true,
  legacyHeaders: false,
  skip: () => process.env.NODE_ENV === 'test',
  message: { error: 'Session activity limit exceeded. Please try again shortly.' },
});


router.use(authenticateToken);




// Handles POST requests for ['/auth/login', '/auth.php'].
router.post(['/auth/login', '/auth.php'], (req, res, next) => {
  const action = req.query.action;
  if (action === 'logout') return authController.logout(req, res, next);
  return authLimiter(req, res, () => {
    if (action === 'reset_password') return authController.resetPassword(req, res, next);
    return authController.login(req, res, next);
  });
});


// Handles GET requests for ['/auth/lockout-status'].
router.get(['/auth/lockout-status'], (req, res) => {
  return authController.lockoutStatus(req, res);
});


// Handles GET requests for ['/auth/me', '/auth.php'].
router.get(['/auth/me', '/auth.php'], requireAuth, (req, res, next) => {
  return authController.me(req, res, next);
});


// Handles POST requests for /auth/logout.
router.post('/auth/logout', requireAuth, authController.logout);


// Handles POST requests for /auth/activity.
router.post('/auth/activity', requireAuth, activityLimiter, authController.activity);



// Handles POST requests for /auth/verify-otp.
router.post('/auth/verify-otp', authLimiter, authController.verifyOtp);


// Handles POST requests for /auth/resend-otp.
router.post('/auth/resend-otp', authLimiter, authController.resendOtp);


// Handles POST requests for /auth/forgot-password.
router.post('/auth/forgot-password', authLimiter, authController.forgotPassword);


// Handles POST requests for /auth/validate-reset-token.
router.post('/auth/validate-reset-token', authLimiter, authController.validateResetToken);


// Handles POST requests for /auth/reset-password.
router.post('/auth/reset-password', authLimiter, authController.resetPassword);




// Handles GET requests for ['/dashboard', '/dashboard.php'].
router.get(['/dashboard', '/dashboard.php'], requireAuth, dashboardController.getSummary);




// Handles POST requests for /attendance/sessions/start.
router.post('/attendance/sessions/start', requireTeacherOnly, attendanceController.startSession);


// Handles POST requests for /attendance/sessions/end.
router.post('/attendance/sessions/end', requireTeacherOnly, attendanceController.endSession);


// Handles GET requests for /attendance/sessions/status.
router.get('/attendance/sessions/status', requireTeacherOnly, attendanceController.getSessionStatus);


// Handles POST requests for /attendance/scan.
router.post('/attendance/scan', scanLimiter, attendanceController.deviceScan);


router.get(
  '/camera/devices/:deviceId/command',
  cameraController.getDeviceCommand
);
router.post(
  '/camera/devices/:deviceId/heartbeat',
  cameraController.heartbeat
);
router.post(
  '/camera/devices/:deviceId/preview',
  express.raw({ type: 'image/jpeg', limit: '500kb' }),
  cameraController.uploadPreviewFrame
);
router.post(
  '/camera/devices/:deviceId/commands',
  requireTeacher,
  cameraController.setDeviceCommand
);
router.post(
  '/camera/devices/:deviceId/flash',
  requireTeacher,
  cameraController.setDeviceFlash
);
router.get(
  '/camera/devices/:deviceId/status',
  requireTeacher,
  cameraController.getDeviceStatus
);
router.get(
  '/camera/devices/:deviceId/events',
  requireTeacher,
  cameraController.getDeviceEvents
);
router.post(
  '/camera/stream-token',
  requireTeacher,
  cameraController.issueStreamToken
);
router.post(
  '/camera/devices/:deviceId/stream-token',
  requireTeacher,
  cameraController.issueStreamToken
);
router.get(
  '/camera/stream',
  cameraController.requireStreamAccess,
  cameraController.streamLiveFrames
);
router.get(
  '/camera/devices/:deviceId/stream',
  cameraController.requireStreamAccess,
  cameraController.streamLiveFrames
);
router.get(
  '/camera/frame',
  cameraController.requireStreamAccess,
  cameraController.getLatestFrame
);
router.get(
  '/camera/devices/:deviceId/frame',
  cameraController.requireStreamAccess,
  cameraController.getLatestFrame
);
router.post(
  '/camera/devices/:deviceId/registrations/:studentId/capture',
  requireTeacherOnly,
  cameraController.captureRegistrationPose
);
router.post(
  '/camera/devices/:deviceId/registrations/:studentId/complete',
  requireTeacherOnly,
  cameraController.completeRegistration
);
router.delete(
  '/camera/devices/:deviceId/registrations/:studentId',
  requireTeacherOnly,
  cameraController.cancelRegistration
);
router.post(
  '/camera/devices/:deviceId/frames',
  express.raw({ type: 'image/jpeg', limit: '500kb' }),
  cameraController.uploadRegistrationFrame
);
router.post(
  '/camera/devices/:deviceId/scan',
  scanLimiter,
  express.raw({ type: 'image/jpeg', limit: '500kb' }),
  cameraController.attendanceScan
);




// Handles GET requests for /fingerprint/devices.
router.get('/fingerprint/devices', requireTeacher, fingerprintController.listDevices);


// Handles GET requests for /fingerprint/device-status.
router.get('/fingerprint/device-status', requireTeacher, fingerprintController.listDeviceStatuses);


// Handles GET requests for /fingerprint/roster.
router.get('/fingerprint/roster', requireTeacher, fingerprintController.listFingerprintRoster);


// Handles POST requests for /fingerprint/enrollments.
router.post('/fingerprint/enrollments', requireTeacherOnly, fingerprintController.createEnrollment);


// Handles GET requests for /fingerprint/enrollments/:enrollmentId.
router.get('/fingerprint/enrollments/:enrollmentId', requireTeacher, fingerprintController.getEnrollmentStatus);


// Handles DELETE requests for /fingerprint/enrollments/:enrollmentId.
router.delete('/fingerprint/enrollments/:enrollmentId', requireTeacherOnly, fingerprintController.cancelEnrollment);


// Handles GET requests for /fingerprint/scan-events.
router.get('/fingerprint/scan-events', requireTeacher, fingerprintController.listScanEvents);
router.get(
  '/fingerprint/devices/:deviceId/command',
  fingerprintDeviceAuth,
  fingerprintController.getDeviceCommand
);
router.post(
  '/fingerprint/enrollments/:enrollmentId/progress',
  fingerprintDeviceAuth,
  fingerprintController.updateEnrollmentProgress
);
router.post(
  '/fingerprint/enrollments/:enrollmentId/result',
  fingerprintDeviceAuth,
  fingerprintController.completeEnrollment
);
router.post(
  '/fingerprint/devices/:deviceId/commands/:commandId/result',
  fingerprintDeviceAuth,
  fingerprintController.completeDeviceCommand
);
router.post(
  '/fingerprint/attendance/scan',
  scanLimiter,
  fingerprintDeviceAuth,
  fingerprintController.attendanceScan
);


router.all(['/attendance', '/attendance.php'], (req, res, next) => {
  if (req.method === 'POST') {
    if (req.query.action === 'device_scan') {
      return scanLimiter(req, res, () => attendanceController.deviceScan(req, res, next));
    }
    return requireAuth(req, res, () => attendanceController.create(req, res, next));
  }
  if (req.method === 'PATCH') {
    return requireAuth(req, res, () => attendanceController.update(req, res, next));
  }
  if (req.method === 'DELETE') {
    return requireAdmin(req, res, () => attendanceController.delete(req, res, next));
  }
  return requireAuth(req, res, () => attendanceController.list(req, res, next));
});



// Handles PATCH requests for /attendance/:id.
router.patch('/attendance/:id', requireAuth, attendanceController.update);


// Handles DELETE requests for /attendance/:id.
router.delete('/attendance/:id', requireAdmin, attendanceController.delete);




// Handles GET requests for ['/students', '/students.php'].
router.get(['/students', '/students.php'], requireAuth, (req, res, next) => {
  return req.query.id
    ? studentController.getById(req, res, next)
    : studentController.list(req, res, next);
});


// Handles GET requests for /students/:id.
router.get('/students/:id', requireAuth, studentController.getById);


// Handles POST requests for ['/students', '/students.php'].
router.post(['/students', '/students.php'], requireAuth, studentController.create);


// Handles PATCH requests for ['/students/:id', '/students.php'].
router.patch(['/students/:id', '/students.php'], requireAuth, studentController.update);


// Handles PUT requests for ['/students/:id', '/students.php'].
router.put(['/students/:id', '/students.php'], requireAuth, studentController.update);


// Handles DELETE requests for ['/students/:id', '/students.php'].
router.delete(['/students/:id', '/students.php'], requireAdmin, studentController.delete);


// Handles POST requests for /students/:id/biometrics.
router.post('/students/:id/biometrics', requireTeacherOnly, studentController.updateBiometrics);




// Handles GET requests for ['/sections', '/sections.php'].
router.get(['/sections', '/sections.php'], requireAuth, sectionController.listSections);


// Handles POST requests for ['/sections', '/sections.php'].
router.post(['/sections', '/sections.php'], requireAdmin, sectionController.createSection);


// Handles PATCH requests for /sections/:id.
router.patch('/sections/:id', requireAdmin, sectionController.updateSection);


// Handles PATCH requests for /sections.php.
router.patch('/sections.php', requireAdmin, sectionController.updateSection);


// Handles PUT requests for /sections.php.
router.put('/sections.php', requireAdmin, sectionController.updateSection);


// Handles DELETE requests for /sections/:id.
router.delete('/sections/:id', requireAdmin, sectionController.deleteSection);


// Handles DELETE requests for /sections.php.
router.delete('/sections.php', requireAdmin, sectionController.deleteSection);



// Handles GET requests for ['/subjects', '/subjects.php'].
router.get(['/subjects', '/subjects.php'], requireAuth, sectionController.listSubjects);


// Handles POST requests for ['/subjects', '/subjects.php'].
router.post(['/subjects', '/subjects.php'], requireAdmin, sectionController.createSubject);


// Handles DELETE requests for ['/subjects', '/subjects.php'].
router.delete(['/subjects', '/subjects.php'], requireAdmin, sectionController.deleteSubject);




// Handles GET requests for ['/users', '/users.php'].
router.get(['/users', '/users.php'], requireAdmin, userController.list);


// Handles POST requests for ['/users', '/users.php'].
router.post(['/users', '/users.php'], requireAdmin, userController.create);


// Handles PATCH requests for ['/users/:id', '/users.php'].
router.patch(['/users/:id', '/users.php'], requireAdmin, userController.update);


// Handles PUT requests for ['/users/:id', '/users.php'].
router.put(['/users/:id', '/users.php'], requireAdmin, userController.update);


// Handles DELETE requests for ['/users/:id', '/users.php'].
router.delete(['/users/:id', '/users.php'], requireAdmin, userController.delete);




// Handles GET requests for ['/schedule', '/schedule.php'].
router.get(['/schedule', '/schedule.php'], requireAuth, scheduleController.list);


// Handles POST requests for ['/schedule', '/schedule.php'].
router.post(['/schedule', '/schedule.php'], requireAdmin, scheduleController.update);


// Handles PUT requests for ['/schedule', '/schedule.php'].
router.put(['/schedule', '/schedule.php'], requireAdmin, scheduleController.update);


// Handles DELETE requests for ['/schedule', '/schedule.php'].
router.delete(['/schedule', '/schedule.php'], requireAdmin, scheduleController.delete);




// Handles GET requests for ['/devices', '/devices.php'].
router.get(['/devices', '/devices.php'], requireAdmin, deviceController.list);


// Handles POST requests for ['/devices', '/devices.php'].
router.post(['/devices', '/devices.php'], requireAdmin, deviceController.create);


// Handles PATCH requests for ['/devices/:id', '/devices.php'].
router.patch(['/devices/:id', '/devices.php'], requireAdmin, deviceController.update);


// Handles PUT requests for ['/devices/:id', '/devices.php'].
router.put(['/devices/:id', '/devices.php'], requireAdmin, deviceController.update);


// Handles DELETE requests for ['/devices/:id', '/devices.php'].
router.delete(['/devices/:id', '/devices.php'], requireAdmin, deviceController.delete);




// Handles GET requests for ['/reports', '/reports.php'].
router.get(['/reports', '/reports.php'], requireAuth, reportController.generate);




// Handles GET requests for ['/logs', '/logs.php'].
router.get(['/logs', '/logs.php'], requireAdmin, logController.list);


// Handles POST requests for ['/logs', '/logs.php'].
router.post(['/logs', '/logs.php'], requireAuth, logController.create);


// Handles POST requests for /activity-logs/attendance-report.
router.post('/activity-logs/attendance-report', requireAuth, logController.createAttendanceReport);




// Handles GET requests for ['/archive', '/archive.php'].
router.get(['/archive', '/archive.php'], requireAdmin, archiveController.list);


// Handles POST requests for /archive/:entity/:id/restore.
router.post('/archive/:entity/:id/restore', requireAdmin, archiveController.restore);


// Handles POST requests for /archive.php.
router.post('/archive.php', requireAdmin, (req, res, next) => {
  if (req.query.action === 'restore') return archiveController.restore(req, res, next);
  return res.status(400).json({ error: 'Unsupported archive action.' });
});


// Handles DELETE requests for ['/archive/:entity/:id', '/archive.php'].
router.delete(['/archive/:entity/:id', '/archive.php'], requireAdmin, archiveController.permanentDelete);




// Handles GET requests for /health.
router.get('/health', (req, res) => {
  res.json({
    status: 'online',
    timestamp: new Date().toISOString(),
  });
});

module.exports = router;
