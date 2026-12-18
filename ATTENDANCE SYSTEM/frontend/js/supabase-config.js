/**
 * supabase-config.js — Cross-tab session sync, cryptographic helpers, and password validation.
 * All Supabase database and auth operations are handled exclusively by the Express.js backend.
 */
(function (global) {
  'use strict';

  function loadStoredSession() {
    try {
      return JSON.parse(localStorage.getItem('att_user') || 'null');
    } catch (e) {
      return null;
    }
  }

  global.addEventListener('storage', function (event) {
    if (event.key !== 'att_user') return;

    if (!event.newValue) {
      sessionStorage.removeItem('att_user');
      sessionStorage.removeItem('att_mfa_pending');
      if (!/\/login(?:\.html)?$/.test(global.location.pathname)) {
        global.location.replace('login.html');
      }
      return;
    }

    try {
      var session = JSON.parse(event.newValue);
      var previousSession = event.oldValue ? JSON.parse(event.oldValue) : null;

      if (!session || !session.ok) return;

      var isLoginPage = /\/login(?:\.html)?$/.test(global.location.pathname);
      if (isLoginPage && new URLSearchParams(global.location.search).get('action') !== 'forgot') {
        if (session.role === 'Administrator') {
          global.location.replace('admin.html');
        } else if (session.role === 'Teacher') {
          global.location.replace('teacher.html');
        }
        return;
      }

      var pageRole = /\/admin(?:\.html)?$/.test(global.location.pathname)
        ? 'Administrator'
        : /\/teacher(?:\.html)?$/.test(global.location.pathname)
          ? 'Teacher'
          : null;
      if (pageRole && (session.role !== pageRole ||
          (previousSession &&
            (previousSession.user_id !== session.user_id ||
             previousSession.email !== session.email ||
             previousSession.role !== session.role)))) {
        if (session.role === 'Administrator') {
          global.location.replace('admin.html');
        } else if (session.role === 'Teacher') {
          global.location.replace('teacher.html');
        } else {
          global.location.replace('login.html');
        }
      }
    } catch (e) {
      // Ignore malformed storage values
    }
  });

  /* ---- Cryptographic Helpers & Password Validation ---- */
  function fallbackSha256(ascii) {
    function rightRotate(value, amount) {
      return (value >>> amount) | (value << (32 - amount));
    }
    var mathPow = Math.pow;
    var maxWord = mathPow(2, 32);
    var lengthProperty = 'length';
    var i, j;
    var result = '';
    var words = [];
    var asciiBitLength = ascii[lengthProperty] * 8;
    var hash = [];
    var k = [];
    var primeCounter = 0;
    var isComposite = {};
    for (var candidate = 2; primeCounter < 64; candidate++) {
      if (!isComposite[candidate]) {
        for (i = 0; i < 313; i += candidate) {
          isComposite[i] = candidate;
        }
        hash[primeCounter] = (mathPow(candidate, 0.5) * maxWord) | 0;
        k[primeCounter++] = (mathPow(candidate, 1 / 3) * maxWord) | 0;
      }
    }
    ascii += '\x80';
    while ((ascii[lengthProperty] % 64) - 56) ascii += '\x00';
    for (i = 0; i < ascii[lengthProperty]; i++) {
      j = ascii.charCodeAt(i);
      if (j >> 8) return '';
      words[i >> 2] |= j << ((3 - (i % 4)) * 8);
    }
    words[words[lengthProperty]] = (asciiBitLength / maxWord) | 0;
    words[words[lengthProperty]] = asciiBitLength;
    for (j = 0; j < words[lengthProperty];) {
      var w = words.slice(j, (j += 16));
      var oldHash = hash.slice(0);
      for (i = 0; i < 64; i++) {
        var w15 = w[i - 15], w2 = w[i - 2];
        var s0 = rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3);
        var s1 = rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10);
        w[i] = i < 16 ? w[i] : (w[i - 16] + s0 + w[i - 7] + s1) | 0;
        var s1_maj = rightRotate(hash[0], 2) ^ rightRotate(hash[0], 13) ^ rightRotate(hash[0], 22);
        var maj = (hash[0] & hash[1]) ^ (hash[0] & hash[2]) ^ (hash[1] & hash[2]);
        var t2 = (s1_maj + maj) | 0;
        var s0_ch = rightRotate(hash[4], 6) ^ rightRotate(hash[4], 11) ^ rightRotate(hash[4], 25);
        var ch = (hash[4] & hash[5]) ^ (~hash[4] & hash[6]);
        var t1 = (hash[7] + s0_ch + ch + k[i] + w[i]) | 0;
        hash = [(t1 + t2) | 0].concat(hash);
        hash[4] = (hash[4] + t1) | 0;
      }
      for (i = 0; i < 8; i++) {
        hash[i] = (hash[i] + oldHash[i]) | 0;
      }
    }
    for (i = 0; i < 8; i++) {
      for (j = 3; j + 1; j--) {
        var b = (hash[i] >> (j * 8)) & 255;
        result += ((b < 16 ? '0' : '') + b.toString(16));
      }
    }
    return result;
  }

  global.sha256Hex = function (str) {
    if (typeof str !== 'string') str = String(str || '');
    if (typeof crypto !== 'undefined' && crypto.subtle && typeof TextEncoder !== 'undefined') {
      try {
        var buffer = new TextEncoder().encode(str);
        return crypto.subtle.digest('SHA-256', buffer).then(function (hash) {
          return Array.prototype.map.call(new Uint8Array(hash), function (x) {
            return ('0' + x.toString(16)).slice(-2);
          }).join('');
        }).catch(function () {
          return fallbackSha256(str);
        });
      } catch (e) {
        // Fall back to pure JS
      }
    }
    return Promise.resolve(fallbackSha256(str));
  };

  global.evaluatePasswordCriteria = function (pwd) {
    var p = String(pwd || '');
    return {
      len: p.length >= 8,
      upper: /[A-Z]/.test(p),
      lower: /[a-z]/.test(p),
      num: /[0-9]/.test(p),
      special: /[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?`~]/.test(p),
      space: p.length > 0 && !/\s/.test(p)
    };
  };

  global.getPasswordStrength = function (pwd, evalRes) {
    var p = String(pwd || '');
    if (!p) {
      return { score: 0, label: 'None', className: '' };
    }
    evalRes = evalRes || global.evaluatePasswordCriteria(p);

    if (!evalRes.space) {
      return { score: 1, label: 'Weak', className: 'weak' };
    }

    var score = 0;
    if (evalRes.len) score++;
    if (evalRes.upper) score++;
    if (evalRes.lower) score++;
    if (evalRes.num) score++;
    if (evalRes.special) score++;

    // All requirements satisfied -> Strong
    if (evalRes.len && evalRes.upper && evalRes.lower && evalRes.num && evalRes.special && evalRes.space) {
      return { score: 3, label: 'Strong', className: 'strong' };
    }

    // Minimum length met and at least 3 complexity rules met -> Medium
    if (evalRes.len && score >= 3) {
      return { score: 2, label: 'Medium', className: 'medium' };
    }

    // Otherwise -> Weak
    return { score: 1, label: 'Weak', className: 'weak' };
  };

  global.validateTeacherPassword = function (pwd, confirmPwd) {
    if (!pwd) {
      return { valid: false, error: 'Password is required.', field: 'password' };
    }
    if (/\s/.test(pwd)) {
      return { valid: false, error: 'Password must not contain any spaces.', field: 'password', rule: 'space' };
    }
    if (pwd.length < 8) {
      return { valid: false, error: 'Password must be at least 8 characters long.', field: 'password', rule: 'len' };
    }
    if (!/[A-Z]/.test(pwd)) {
      return { valid: false, error: 'Password must contain at least one uppercase letter (A–Z).', field: 'password', rule: 'upper' };
    }
    if (!/[a-z]/.test(pwd)) {
      return { valid: false, error: 'Password must contain at least one lowercase letter (a–z).', field: 'password', rule: 'lower' };
    }
    if (!/[0-9]/.test(pwd)) {
      return { valid: false, error: 'Password must contain at least one number (0–9).', field: 'password', rule: 'num' };
    }
    if (!/[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?`~]/.test(pwd)) {
      return { valid: false, error: 'Password must contain at least one special character (e.g., !, @, #, $, %).', field: 'password', rule: 'special' };
    }
    if (confirmPwd === undefined || confirmPwd === '') {
      return { valid: false, error: 'Please confirm your password.', field: 'confirm_password' };
    }
    if (pwd !== confirmPwd) {
      return { valid: false, error: 'Password and Confirm Password fields must match.', field: 'confirm_password' };
    }
    return { valid: true };
  };

})(window);
