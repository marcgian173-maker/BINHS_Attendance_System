// Configuration: creates and shares the external service connection settings.
const { createClient } = require('@supabase/supabase-js');
const { SUPABASE_URL } = require('./supabase');

let client;




// Runs the get fingerprint supabase operation.
function getFingerprintSupabase() {
  const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!serviceRoleKey) {
    const error = new Error('SUPABASE_SERVICE_ROLE_KEY is required for fingerprint integration.');
    error.status = 503;
    throw error;
  }

  if (!client) {
    client = createClient(SUPABASE_URL, serviceRoleKey, {
      auth: { persistSession: false, autoRefreshToken: false },
    });
  }
  return client;
}

module.exports = { getFingerprintSupabase };
