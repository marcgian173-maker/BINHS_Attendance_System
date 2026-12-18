// Configuration: creates and shares the external service connection settings.
const path = require('path');
require('dotenv').config({ path: path.resolve(__dirname, '../../../.env') });
const { createClient } = require('@supabase/supabase-js');

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_KEY = process.env.SUPABASE_KEY;
const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;




// Runs the decode jwt payload operation.
function decodeJwtPayload(token) {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    return JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch (_err) {
    return null;
  }
}




// Runs the is privileged supabase key operation.
function isPrivilegedSupabaseKey(key, serviceRoleKey = SUPABASE_SERVICE_ROLE_KEY) {
  const value = String(key || '').trim();
  if (!value) return false;
  if (value.startsWith('sb_secret_')) return true;
  if (serviceRoleKey && value === String(serviceRoleKey).trim()) return true;
  const payload = decodeJwtPayload(value);
  return Boolean(payload && String(payload.role || '').toLowerCase() === 'service_role');
}

if (!SUPABASE_URL || !SUPABASE_KEY) {
  throw new Error('[Supabase Config Error] Missing SUPABASE_URL or SUPABASE_KEY in environment variables. Please check your .env file.');
}

if (isPrivilegedSupabaseKey(SUPABASE_KEY)) {
  throw new Error('[Supabase Config Error] SUPABASE_KEY must be a public/publishable key, not a secret or service-role key.');
}


if (process.env.NODE_ENV === 'production') {
  let parsedUrl;
  try {
    parsedUrl = new URL(SUPABASE_URL);
  } catch (_err) {
    throw new Error('[Supabase Config Error] SUPABASE_URL must be a valid HTTPS URL in production.');
  }
  if (parsedUrl.protocol !== 'https:') {
    throw new Error('[Supabase Config Error] SUPABASE_URL must use HTTPS in production.');
  }
  if (!SUPABASE_SERVICE_ROLE_KEY) {
    throw new Error('[Supabase Config Error] SUPABASE_SERVICE_ROLE_KEY is required in production.');
  }
}


const supabase = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY || SUPABASE_KEY, {
  auth: {
    persistSession: false,
    autoRefreshToken: false,
  },
});




// Runs the get authenticated client operation.
function getAuthenticatedClient(accessToken) {
  if (!accessToken) return supabase;
  return createClient(SUPABASE_URL, SUPABASE_KEY, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
    },
    global: {
      headers: {
        Authorization: `Bearer ${accessToken}`,
      },
    },
  });
}




// Runs the create auth client operation.
function createAuthClient() {
  return createClient(SUPABASE_URL, SUPABASE_KEY, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
    },
  });
}

module.exports = {
  supabase,
  getAuthenticatedClient,
  createAuthClient,
  isPrivilegedSupabaseKey,
  SUPABASE_URL,
  SUPABASE_KEY,
};
