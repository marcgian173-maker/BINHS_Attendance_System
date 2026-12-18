// Browser module: handles session timeout page behavior and communicates with backend APIs.
(function (global) {
  'use strict';

  var IDLE_TIMEOUT_MS = 420000;
  var ACTIVITY_STORAGE_KEY = 'att_last_activity';
  var TIMEOUT_NOTICE_KEY = 'att_timeout_notice';
  var ACTIVITY_PING_INTERVAL_MS = 1000;
  var ACTIVITY_BROADCAST_INTERVAL_MS = 250;
  var TIMEOUT_REDIRECT_DELAY_MS = 1500;
  var session = loadSession();
  var tokenPayload = decodeTokenPayload(session && session.token);
  var tokenIssuedAtMs = getTokenIssuedAtMs(session && session.token, tokenPayload);
  var expectedRole = /\/admin(?:\.html)?$/i.test(global.location.pathname)
    ? 'Administrator'
    : /\/teacher(?:\.html)?$/i.test(global.location.pathname)
      ? 'Teacher'
      : null;
  var sessionRole = normalizeRole(session && session.role);


  if (!expectedRole || !session || sessionRole !== expectedRole ||
      !session.token || !tokenPayload || !tokenPayload.session_id) {
    return;
  }

  var sessionId = tokenPayload.session_id;
  var lastActivityAt = getInitialActivityTime();
  var lastPingAt = 0;
  var lastBroadcastAt = 0;
  var timeoutHandle = null;
  var stopped = false;
  var timeoutStarted = false;


  // Runs the load session operation.
  function loadSession() {
    try {
      return JSON.parse(global.localStorage.getItem('att_user') || 'null');
    } catch (error) {
      return null;
    }
  }


  // Runs the normalize role operation.
  function normalizeRole(role) {
    var value = String(role || '').trim().toLowerCase();
    if (value === 'administrator' || value === 'admin') return 'Administrator';
    if (value === 'teacher') return 'Teacher';
    return null;
  }



  // Runs the decode token payload operation.
  function decodeTokenPayload(token) {
    if (typeof token !== 'string') return null;
    var parts = token.split('.');
    if (parts.length !== 2 && parts.length !== 3) return null;
    try {
      var payloadPart = parts.length === 2 ? parts[0] : parts[1];
      var encoded = payloadPart.replace(/-/g, '+').replace(/_/g, '/');
      while (encoded.length % 4) encoded += '=';
      var binary = global.atob(encoded);
      var bytes = new Uint8Array(binary.length);
      for (var index = 0; index < binary.length; index += 1) {
        bytes[index] = binary.charCodeAt(index);
      }
      return JSON.parse(new global.TextDecoder().decode(bytes));
    } catch (error) {
      return null;
    }
  }


  // Runs the get token issued at ms operation.
  function getTokenIssuedAtMs(token, payload) {
    if (!payload || !Number.isFinite(Number(payload.iat))) return 0;
    return token.split('.').length === 2
      ? Number(payload.iat)
      : Number(payload.iat) * 1000;
  }


  // Runs the get initial activity time operation.
  function getInitialActivityTime() {
    var sessionStartedAt = Number(session.session_activity_at) || tokenIssuedAtMs;
    try {
      var stored = JSON.parse(global.localStorage.getItem(ACTIVITY_STORAGE_KEY) || 'null');
      if (stored && stored.session_id === sessionId &&
          Number.isFinite(stored.timestamp)) {
        return Math.max(stored.timestamp, sessionStartedAt);
      }
    } catch (error) {
      console.warn('[Session Timeout] Could not read the shared activity timestamp.', error);
    }
    return sessionStartedAt || Date.now();
  }



  // Runs the api base operation.
  function apiBase() {
    var location = global.location;
    return location.protocol === 'file:' ||
      ((location.hostname === 'localhost' || location.hostname === '127.0.0.1') &&
        (location.port === '5500' || location.port === '5501'))
      ? 'http://localhost:3000'
      : '';
  }



  // Runs the schedule timeout operation.
  function scheduleTimeout() {
    if (timeoutHandle) global.clearTimeout(timeoutHandle);
    var remaining = Math.max(0, lastActivityAt + IDLE_TIMEOUT_MS - Date.now());
    timeoutHandle = global.setTimeout(checkTimeout, remaining);
  }


  // Runs the check timeout operation.
  function checkTimeout() {
    if (stopped) return;
    var sharedActivityAt = readSharedActivityTime();
    if (sharedActivityAt > lastActivityAt) lastActivityAt = sharedActivityAt;
    var remaining = lastActivityAt + IDLE_TIMEOUT_MS - Date.now();
    if (remaining > 0) {
      scheduleTimeout();
      return;
    }
    beginTimeoutLogout();
  }


  // Runs the read shared activity time operation.
  function readSharedActivityTime() {
    try {
      var stored = JSON.parse(global.localStorage.getItem(ACTIVITY_STORAGE_KEY) || 'null');
      return stored && stored.session_id === sessionId &&
        Number.isFinite(stored.timestamp) ? stored.timestamp : 0;
    } catch (error) {
      console.warn('[Session Timeout] Could not read the shared activity timestamp.', error);
      return 0;
    }
  }



  // Runs the broadcast activity operation.
  function broadcastActivity(timestamp, force) {
    if (!force && timestamp - lastBroadcastAt < ACTIVITY_BROADCAST_INTERVAL_MS) return;
    lastBroadcastAt = timestamp;
    try {
      global.localStorage.setItem(ACTIVITY_STORAGE_KEY, JSON.stringify({
        session_id: sessionId,
        timestamp: timestamp,
      }));
    } catch (error) {
      console.error('[Session Timeout] Could not synchronize activity across tabs.', error);
    }
  }



  // Runs the send activity ping operation.
  function sendActivityPing(timestamp) {
    if (timestamp - lastPingAt < ACTIVITY_PING_INTERVAL_MS) return;
    lastPingAt = timestamp;
    global.fetch(apiBase() + '/api/auth/activity', {
      method: 'POST',
      headers: {
        'Authorization': 'Bearer ' + session.token,
        'X-Session-Token': session.token,
        'Content-Type': 'application/json',
      },
      credentials: 'include',
    }).then(function (response) {
      if (response.status !== 401) {
        if (!response.ok) throw new Error('Activity endpoint returned HTTP ' + response.status + '.');
        return null;
      }
      return response.json().catch(function () { return {}; }).then(function (data) {
        if (data.code === 'SESSION_TIMEOUT') beginTimeoutLogout();
        else if (data.code !== 'AUTH_SERVICE_UNAVAILABLE') beginOrdinaryLogout();
      });
    }).catch(function (error) {
      console.error('[Session Timeout] Activity could not be verified by the server.', error);
    });
  }



  // Runs the record activity operation.
  function recordActivity(event) {
    if (stopped || !event.isTrusted) return;
    var timestamp = Date.now();
    lastActivityAt = timestamp;
    broadcastActivity(timestamp, event.type !== 'pointermove' &&
      event.type !== 'touchmove' &&
      event.type !== 'scroll' && event.type !== 'wheel');
    scheduleTimeout();
    sendActivityPing(timestamp);
  }


  // Runs the clear timers operation.
  function clearTimers() {
    if (timeoutHandle) global.clearTimeout(timeoutHandle);
    timeoutHandle = null;
  }


  // Runs the clear local session operation.
  function clearLocalSession() {
    global.localStorage.removeItem('att_user');
    global.localStorage.removeItem(ACTIVITY_STORAGE_KEY);
    global.sessionStorage.removeItem('att_user');
    global.sessionStorage.removeItem('att_mfa_pending');
  }


  // Runs the redirect to login operation.
  function redirectToLogin() {
    if (!/\/login(?:\.html)?$/i.test(global.location.pathname)) {
      global.location.replace('login.html');
    }
  }


  // Runs the show timeout notice operation.
  function showTimeoutNotice() {
    var toast = global.document.getElementById('toast');
    if (!toast) return false;
    toast.textContent = 'Session Expired. Your session has expired due to prolonged inactivity. For your security, you have been automatically logged out. Please log in again to continue.';
    toast.classList.add('show');
    return true;
  }



  // Runs the begin ordinary logout operation.
  function beginOrdinaryLogout() {
    if (stopped) return;
    stopped = true;
    clearTimers();
    clearLocalSession();
    try {
      global.localStorage.removeItem(TIMEOUT_NOTICE_KEY);
    } catch (error) {}
    redirectToLogin();
  }



  // Runs the begin timeout logout operation.
  function beginTimeoutLogout() {
    if (stopped || timeoutStarted) return;
    timeoutStarted = true;
    stopped = true;
    clearTimers();
    try {
      global.localStorage.setItem(TIMEOUT_NOTICE_KEY, JSON.stringify({
        id: sessionId + ':' + Date.now(),
        reason: 'inactivity',
        timestamp: Date.now(),
        session_id: sessionId,
      }));
    } catch (error) {
      console.error('[Session Timeout] Could not preserve the timeout notice.', error);
    }

    var noticeDisplayed = showTimeoutNotice();
    var token = session && session.token;
    if (token) {
      var apiBase = (global.location.port === '5500' || global.location.port === '5501')
        ? 'http://localhost:3000'
        : '';
      try {
        global.fetch(apiBase + '/api/auth/logout', {
          method: 'POST',
          headers: {
            'Authorization': 'Bearer ' + token,
            'X-Session-Token': token,
            'Content-Type': 'application/json',
          },
          credentials: 'include',
          keepalive: true,
        }).catch(function () {});
      } catch (error) {}
    }

    clearLocalSession();
    global.setTimeout(redirectToLogin, noticeDisplayed ? TIMEOUT_REDIRECT_DELAY_MS : 0);
  }


  global.document.addEventListener('pointermove', recordActivity, { passive: true });
  global.document.addEventListener('pointerdown', recordActivity, { passive: true });
  global.document.addEventListener('click', recordActivity, { passive: true });
  global.document.addEventListener('keydown', recordActivity, { passive: true });
  global.document.addEventListener('input', recordActivity, { passive: true });
  global.document.addEventListener('change', recordActivity, { passive: true });
  global.document.addEventListener('scroll', recordActivity, { passive: true, capture: true });
  global.document.addEventListener('wheel', recordActivity, { passive: true });
  global.document.addEventListener('touchstart', recordActivity, { passive: true });
  global.document.addEventListener('touchmove', recordActivity, { passive: true });

  global.addEventListener('storage', function (event) {
    if (event.key === ACTIVITY_STORAGE_KEY) {
      var sharedActivityAt = readSharedActivityTime();
      if (sharedActivityAt > lastActivityAt) {
        lastActivityAt = sharedActivityAt;
        scheduleTimeout();
      }
    } else if (event.key === 'att_user' && !event.newValue) {
      stopped = true;
      clearTimers();
      global.localStorage.removeItem(ACTIVITY_STORAGE_KEY);
      redirectToLogin();
    }
  });

  global.document.addEventListener('visibilitychange', function () {
    if (!global.document.hidden) checkTimeout();
  });
  global.addEventListener('pageshow', checkTimeout);

  global.attendanceSessionTimeout = {
    check: checkTimeout,
    handleServerTimeout: beginTimeoutLogout,
    getIdleTimeoutMs: function () { return IDLE_TIMEOUT_MS; },
  };

  scheduleTimeout();
  checkTimeout();
})(window);
