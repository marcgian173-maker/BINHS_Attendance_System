// Browser module: handles otp verification page behavior and communicates with backend APIs.
(function () {
  'use strict';


  var rawMfa = sessionStorage.getItem('att_mfa_pending');
  if (!rawMfa) {
    window.location.replace('login.html');
    return;
  }

  var mfaData = null;
  try {
    mfaData = JSON.parse(rawMfa);
  } catch (e) {
    sessionStorage.removeItem('att_mfa_pending');
    window.location.replace('login.html');
    return;
  }

  if (!mfaData || !mfaData.mfa_ticket) {
    sessionStorage.removeItem('att_mfa_pending');
    window.location.replace('login.html');
    return;
  }

  var emailDisplay = document.getElementById('mfaEmailDisplay');
  var timerDisplay = document.getElementById('timerDisplay');
  var countdownPill = document.getElementById('countdownPill');
  var attemptsText = document.getElementById('attemptsText');
  var otpForm = document.getElementById('otpForm');
  var otpInputs = Array.from(document.querySelectorAll('.otp-digit'));
  var submitBtn = document.getElementById('submit');
  var submitLabel = document.getElementById('label');
  var resendBtn = document.getElementById('resendBtn');
  var cooldownText = document.getElementById('cooldownText');
  var errorBox = document.getElementById('error');
  var errorText = document.getElementById('error-text');

  if (emailDisplay) {
    emailDisplay.textContent = mfaData.masked_email || mfaData.email || 'your registered email';
  }


  // Runs the get api endpoint operation.
  function getApiEndpoint(route) {
    return route;
  }



  // Runs the show error operation.
  function showError(msg) {
    if (!errorBox || !errorText) return;
    errorText.textContent = msg || 'An error occurred during verification.';
    errorBox.classList.add('show');
    otpInputs.forEach(function (input) {
      input.classList.add('has-error');
    });
    setTimeout(function () {
      otpInputs.forEach(function (input) {
        input.classList.remove('has-error');
      });
    }, 1000);
  }


  // Runs the clear error operation.
  function clearError() {
    if (errorBox) errorBox.classList.remove('show');
    otpInputs.forEach(function (input) {
      input.classList.remove('has-error');
    });
  }


  var expiryTimestamp = mfaData.expires_at || (Date.now() + 5 * 60 * 1000);
  var expiryInterval = null;


  // Runs the update expiry countdown operation.
  function updateExpiryCountdown() {
    var now = Date.now();
    var remainingSeconds = Math.max(0, Math.ceil((expiryTimestamp - now) / 1000));

    var mins = Math.floor(remainingSeconds / 60);
    var secs = remainingSeconds % 60;
    var formatted = (mins < 10 ? '0' : '') + mins + ':' + (secs < 10 ? '0' : '') + secs;

    if (timerDisplay) {
      timerDisplay.textContent = formatted;
    }

    if (remainingSeconds <= 60 && countdownPill) {
      countdownPill.classList.add('is-expiring');
    } else if (countdownPill) {
      countdownPill.classList.remove('is-expiring');
    }

    if (remainingSeconds <= 0) {
      clearInterval(expiryInterval);
      expiryInterval = null;
      if (submitBtn) submitBtn.disabled = true;
      showError('Your 6-digit verification code has expired. Please click "Resend Code" below to receive a new one.');
    }
  }


  // Runs the start expiry timer operation.
  function startExpiryTimer() {
    if (expiryInterval) clearInterval(expiryInterval);
    updateExpiryCountdown();
    expiryInterval = setInterval(updateExpiryCountdown, 1000);
  }

  startExpiryTimer();


  var resendCooldownSeconds = 60;
  var resendInterval = null;


  // Runs the update resend cooldown operation.
  function updateResendCooldown() {
    if (resendCooldownSeconds > 0) {
      resendCooldownSeconds -= 1;
      if (resendBtn) resendBtn.disabled = true;
      if (cooldownText) cooldownText.textContent = '(' + resendCooldownSeconds + 's)';
    } else {
      clearInterval(resendInterval);
      resendInterval = null;
      if (resendBtn) resendBtn.disabled = false;
      if (cooldownText) cooldownText.textContent = '';
    }
  }


  // Runs the start resend cooldown operation.
  function startResendCooldown(seconds) {
    resendCooldownSeconds = (typeof seconds === 'number') ? seconds : 60;
    if (resendInterval) clearInterval(resendInterval);
    if (resendBtn) resendBtn.disabled = true;
    if (cooldownText) cooldownText.textContent = '(' + resendCooldownSeconds + 's)';
    resendInterval = setInterval(updateResendCooldown, 1000);
  }

  startResendCooldown(mfaData.cooldown_remaining || 60);


  otpInputs.forEach(function (input, index) {
    input.addEventListener('input', function (e) {
      clearError();
      var val = input.value.replace(/[^0-9]/g, '');
      input.value = val ? val.charAt(val.length - 1) : '';

      if (input.value) {
        input.classList.add('is-filled');
        if (index < otpInputs.length - 1) {
          otpInputs[index + 1].focus();
        }
      } else {
        input.classList.remove('is-filled');
      }

      var currentCode = otpInputs.map(function (inp) { return inp.value; }).join('');
      if (currentCode.length === 6) {
        submitOtp(currentCode);
      }
    });

    input.addEventListener('keydown', function (e) {
      if (e.key === 'Backspace') {
        if (!input.value && index > 0) {
          otpInputs[index - 1].focus();
          otpInputs[index - 1].value = '';
          otpInputs[index - 1].classList.remove('is-filled');
        } else {
          input.value = '';
          input.classList.remove('is-filled');
        }
      } else if (e.key === 'ArrowLeft' && index > 0) {
        otpInputs[index - 1].focus();
      } else if (e.key === 'ArrowRight' && index < otpInputs.length - 1) {
        otpInputs[index + 1].focus();
      }
    });

    input.addEventListener('paste', function (e) {
      e.preventDefault();
      clearError();
      var pastedData = (e.clipboardData || window.clipboardData).getData('text');
      var digits = pastedData.replace(/[^0-9]/g, '').slice(0, 6);

      if (digits.length > 0) {
        for (var i = 0; i < digits.length; i++) {
          if (otpInputs[i]) {
            otpInputs[i].value = digits[i];
            otpInputs[i].classList.add('is-filled');
          }
        }
        var nextIndex = Math.min(digits.length, otpInputs.length - 1);
        otpInputs[nextIndex].focus();

        if (digits.length === 6) {
          submitOtp(digits);
        }
      }
    });
  });

  if (otpInputs[0]) {
    setTimeout(function () { otpInputs[0].focus(); }, 150);
  }


  var isSubmitting = false;


  // Runs the submit otp operation.
  function submitOtp(code) {
    if (isSubmitting) return;

    if (!code || code.length !== 6) {
      showError('Please enter all 6 digits of your verification code.');
      return;
    }

    clearError();
    isSubmitting = true;
    if (submitBtn) submitBtn.disabled = true;
    if (submitLabel) submitLabel.textContent = 'Verifying code…';

    fetch(getApiEndpoint('/api/auth/verify-otp'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mfa_ticket: mfaData.mfa_ticket,
        otp: code
      })
    })
      .then(function (res) {
        return res.json().catch(function () { return {}; }).then(function (data) {
          return { status: res.status, ok: res.ok, data: data };
        });
      })
      .then(function (result) {
        isSubmitting = false;

        if (result.ok && result.data && result.data.ok) {
          var data = result.data;

          var session = {
            ok: true,
            role: data.role,
            full_name: data.full_name,
            user_id: data.user_id,
            email: data.email,
            token: data.token,
            session_activity_at: Date.now(),
            assignments: data.assignments || [],
            section_name: data.section_name || null,
            section_id: data.section_id || null,
            subject_name: data.subject_name || null,
            assignment_id: data.assignment_id || null
          };

          localStorage.setItem('att_user', JSON.stringify(session));
          localStorage.removeItem('att_timeout_notice');
          sessionStorage.removeItem('att_mfa_pending');

          if (submitLabel) submitLabel.textContent = 'Verified! Redirecting…';

          setTimeout(function () {
            if (data.role === 'Administrator') {
              window.location.replace('admin.html');
            } else if (data.role === 'Teacher') {
              window.location.replace('teacher.html');
            } else {
              window.location.replace('login.html');
            }
          }, 400);
          return;
        }

        if (submitBtn) submitBtn.disabled = false;
        if (submitLabel) submitLabel.textContent = 'Verify & Continue';

        var errData = (result && result.data) || {};
        var errMsg = errData.error || 'Verification code is invalid or expired.';

        if (errData.remainingAttempts != null && attemptsText) {
          attemptsText.textContent = errData.remainingAttempts + ' attempt' + (errData.remainingAttempts === 1 ? '' : 's') + ' remaining';
        }


        if (errData.locked || result.status === 429) {
          sessionStorage.removeItem('att_mfa_pending');
          otpInputs.forEach(function (inp) { inp.disabled = true; });
          if (submitBtn) submitBtn.disabled = true;
          showError('Maximum verification attempts reached (5 attempts). For your security, you must log in again.');
          setTimeout(function () {
            window.location.replace('login.html');
          }, 3500);
          return;
        }

        showError(errMsg);
        otpInputs.forEach(function (inp) {
          inp.value = '';
          inp.classList.remove('is-filled');
        });
        if (otpInputs[0]) otpInputs[0].focus();
      })
      .catch(function (err) {
        isSubmitting = false;
        if (submitBtn) submitBtn.disabled = false;
        if (submitLabel) submitLabel.textContent = 'Verify & Continue';
        showError(err.message || 'Unable to connect to verification server. Please check your network connection.');
      });
  }

  if (otpForm) {
    otpForm.addEventListener('submit', function (e) {
      e.preventDefault();
      var code = otpInputs.map(function (inp) { return inp.value; }).join('');
      submitOtp(code);
    });
  }


  if (resendBtn) {
    resendBtn.addEventListener('click', function () {
      if (resendBtn.disabled) return;

      clearError();
      resendBtn.disabled = true;
      if (cooldownText) cooldownText.textContent = '(Sending…)';

      fetch(getApiEndpoint('/api/auth/resend-otp'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mfa_ticket: mfaData.mfa_ticket })
      })
        .then(function (res) {
          return res.json().catch(function () { return {}; }).then(function (data) {
            return { status: res.status, ok: res.ok, data: data };
          });
        })
        .then(function (result) {
          if (result.ok && result.data && result.data.ok) {
            otpInputs.forEach(function (inp) {
              inp.value = '';
              inp.classList.remove('is-filled');
              inp.disabled = false;
            });
            if (submitBtn) submitBtn.disabled = false;

            expiryTimestamp = result.data.expires_at || (Date.now() + 5 * 60 * 1000);
            mfaData.expires_at = expiryTimestamp;
            sessionStorage.setItem('att_mfa_pending', JSON.stringify(mfaData));
            startExpiryTimer();

            if (attemptsText) attemptsText.textContent = '5 attempts remaining';

            startResendCooldown(result.data.cooldown_remaining || 60);

            if (otpInputs[0]) otpInputs[0].focus();

            if (errorBox && errorText) {
              errorBox.className = 'success-msg show';
              errorText.textContent = 'A fresh 6-digit code has been sent to your email. Please check your inbox.';
              setTimeout(function () {
                errorBox.className = 'error-msg';
              }, 6000);
            }
            return;
          }

          var errData = (result && result.data) || {};
          if (errData.cooldown) {
            startResendCooldown(errData.remainingSeconds || 60);
          } else {
            resendBtn.disabled = false;
            if (cooldownText) cooldownText.textContent = '';
          }
          showError(errData.error || 'Failed to resend code. Please try again.');
        })
        .catch(function (err) {
          resendBtn.disabled = false;
          if (cooldownText) cooldownText.textContent = '';
          showError(err.message || 'Unable to connect to verification server. Please try again.');
        });
    });
  }
})();
