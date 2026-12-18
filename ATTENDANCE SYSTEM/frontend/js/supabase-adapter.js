// Browser module: handles supabase adapter page behavior and communicates with backend APIs.
(function (global) {
  'use strict';


  // Runs the today pht operation.
  function todayPHT() {
    return PHT.getPhilippineDate();
  }



  // Runs the get api base operation.
  function getApiBase() {
    if (typeof global.location === 'object' &&
        (global.location.port === '5500' || global.location.port === '5501')) {
      return 'http://localhost:3000';
    }
    return '';
  }


  // Runs the get current user operation.
  function getCurrentUser() {
    try {
      return JSON.parse(localStorage.getItem('att_user') || 'null');
    } catch (e) {
      return null;
    }
  }


  // Runs the get auth token operation.
  function getAuthToken(user) {
    return user && user.token ? String(user.token) : '';
  }


  // Runs the parse query operation.
  function parseQuery(url) {
    var q = {};
    var idx = String(url || '').indexOf('?');
    if (idx < 0) return q;
    url.slice(idx + 1).split('&').forEach(function (p) {
      var parts = p.split('=');
      if (parts[0]) q[decodeURIComponent(parts[0])] = decodeURIComponent(parts[1] || '');
    });
    return q;
  }


  // Runs the get base url operation.
  function getBaseUrl(url) {
    var s = String(url || '');
    var idx = s.indexOf('?');
    return idx >= 0 ? s.slice(0, idx) : s;
  }



  // Runs the get log category operation.
  function getLogCategory(action, storedCategory) {
    var existingCategory = String(storedCategory || '').trim().toLowerCase();
    if (existingCategory === 'attendance correction or manual modification' ||
        existingCategory === 'manual attendance modification') {
      return 'Manual Attendance Modification';
    }
    if (existingCategory === 'student registration and modification') return 'Student Registration and Modification';
    if (existingCategory === 'account creation and modification') return 'Account Creation and Modification';
    if (existingCategory === 'facial and fingerprint registration') return 'Facial and Fingerprint Registration';
    if (existingCategory === 'schedule creation and modification') return 'Schedule Creation and Modification';
    if (existingCategory === 'device connection and disconnection') return 'Device Connection and Disconnection';
    if (existingCategory === 'attendance report generation') return 'Attendance Report Generation';

    if (!action) return null;
    var a = String(action).toUpperCase();
    if (/^ACCOUNT_/.test(a) || a === 'PASSWORD_RESET' || a === 'ASSIGNMENTS_UPDATED' || a.indexOf('TEACHER') >= 0) {
      return 'Account Creation and Modification';
    }
    if (/^STUDENT_/.test(a)) return 'Student Registration and Modification';
    if (a === 'REGISTER_FACIAL' || a === 'REGISTER_FINGERPRINT' ||
        a === 'FACE_REGISTERED' || a === 'FINGERPRINT_REGISTERED' ||
        a === 'REGISTER_FACE' || a === 'REGISTER_FP' ||
        a.indexOf('FACIAL') >= 0 || a.indexOf('FINGERPRINT') >= 0 || a.indexOf('BIOMETRIC') >= 0) {
      return 'Facial and Fingerprint Registration';
    }
    if (/^ATTENDANCE_/.test(a)) return 'Manual Attendance Modification';
    if (/^SCHEDULE_/.test(a) || /^SETTINGS_/.test(a) || /^SECTION_/.test(a) || /^SUBJECT_/.test(a)) {
      return 'Schedule Creation and Modification';
    }
    if (/^DEVICE_/.test(a)) return 'Device Connection and Disconnection';
    if (/^REPORT_/.test(a) || a === 'EXPORTED EXCEL' || a === 'GENERATED REPORT' || a === 'COPIED EXCEL DATA') {
      return 'Attendance Report Generation';
    }
    return null;
  }


  var lastLoggedAction = { key: '', time: 0 };

  // Runs the log action operation.
  function logAction(action, details, result, explicitCat) {
    var user = getCurrentUser();
    var token = getAuthToken(user);
    if (!token) return Promise.resolve();

    var userId = user ? (user.user_id || user.id) : null;
    var cat = explicitCat || getLogCategory(action);
    var resStatus = result || 'Success';

    var now = Date.now();
    var dedupKey = String(action) + '|' + String(details) + '|' + String(userId) + '|' + String(resStatus);
    if (lastLoggedAction.key === dedupKey && (now - lastLoggedAction.time) < 4000) {
      return Promise.resolve();
    }
    lastLoggedAction = { key: dedupKey, time: now };

    return fetch(getApiBase() + '/api/logs', {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': 'Bearer ' + token,
        'X-Session-Token': token
      },
      body: JSON.stringify({
        action: action,
        category: cat || 'Account Creation and Modification',
        details: details || '',
        result: resStatus
      })
    }).catch(function (err) {
      console.warn('[Activity Log Insert Warning]', err);
    });
  }

  global.logAction = logAction;


  global.logAttendanceReportActivity = function (action) {
    var user = getCurrentUser();
    var token = getAuthToken(user);
    var headers = { 'Content-Type': 'application/json' };
    if (token) {
      headers.Authorization = 'Bearer ' + token;
      headers['X-Session-Token'] = token;
    }

    return fetch(getApiBase() + '/api/activity-logs/attendance-report', {
      method: 'POST',
      credentials: 'include',
      headers: headers,
      body: JSON.stringify({ action: action })
    }).then(function (response) {
      return response.text().then(function (text) {
        var data = null;
        if (text) {
          try { data = JSON.parse(text); } catch (error) {
            throw new Error('The activity log endpoint returned an invalid response.');
          }
        }
        if (!response.ok) {
          throw new Error(data && data.error
            ? data.error
            : 'Unable to record the attendance report activity (' + response.status + ').');
        }
        return data;
      });
    });
  };


  global.supabaseApiRouter = function (path, opts) {
    opts = opts || {};
    var method = (opts.method || 'GET').toUpperCase();
    var base = getBaseUrl(path).replace(/^\/?api\//, '');
    var query = parseQuery(path);
    var currentUser = getCurrentUser();
    var apiToken = getAuthToken(currentUser);

    if (!apiToken) {
      return Promise.reject(new Error('Unauthorized'));
    }

    var apiPath = String(path || '').replace(/^\/?api\//, '').replace(/^\//, '');
    var headers = Object.assign({}, opts.headers || {}, {
      'Authorization': 'Bearer ' + apiToken,
      'X-Session-Token': apiToken
    });
    if (opts.body && !headers['Content-Type'] && !headers['content-type']) {
      headers['Content-Type'] = 'application/json';
    }
    var requestBody = opts.body;
    if (requestBody && typeof requestBody !== 'string') {
      requestBody = JSON.stringify(requestBody);
    }

    return fetch(getApiBase() + '/api/' + apiPath, {
      method: method,
      credentials: 'include',
      headers: headers,
      body: requestBody
    }).then(function (response) {
      return response.text().then(function (text) {
        var data = text;
        var contentType = response.headers && response.headers.get
          ? response.headers.get('content-type') || ''
          : '';
        if (text && contentType.indexOf('json') >= 0) {
          try { data = JSON.parse(text); } catch (error) {
            throw new Error('The server returned an invalid JSON response.');
          }
        }
        if (!response.ok) {
          var message = data && typeof data === 'object'
            ? (data.error || data.message)
            : '';
          if (response.status === 401) {
            if (data && data.code === 'SESSION_TIMEOUT' && global.attendanceSessionTimeout) {
              global.attendanceSessionTimeout.handleServerTimeout();
            } else {
              localStorage.removeItem('att_user');
              sessionStorage.clear();
              global.location.href = 'login.html';
            }
          }
          throw new Error(message || 'Server request failed (' + response.status + ').');
        }
        if (data && data.auth_password_synced === false) {
          throw new Error('The password was changed, but the sign-in provider could not be updated. Contact the administrator.');
        }
        if (base === 'reports.php' && query.export === 'excel' && typeof data === 'string') {
          var reportBlob = new Blob([data], { type: 'text/csv;charset=utf-8;' });
          var reportLink = document.createElement('a');
          reportLink.href = URL.createObjectURL(reportBlob);
          reportLink.download = 'attendance_report_' + todayPHT() + '.csv';
          reportLink.click();
          URL.revokeObjectURL(reportLink.href);
          return { ok: true };
        }
        return data;
      });
    });
  };
})(window);
