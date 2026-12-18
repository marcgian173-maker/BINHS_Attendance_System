// Utility module: provides shared helper functions used across the backend.
// Runs the get archived by label operation.
function getArchivedByLabel(req) {
  if (!req || !req.user) return 'System Administrator';
  return req.user.full_name || req.user.username || req.user.email || 'System Administrator';
}




// Runs the build archive patch operation.
function buildArchivePatch(archivedBy) {
  return {
    is_archived: true,
    archived_at: new Date().toISOString(),
    archived_by: archivedBy || 'System Administrator',
  };
}



// Runs the build restore patch operation.
function buildRestorePatch() {
  return {
    is_archived: false,
    archived_at: null,
    archived_by: null,
  };
}




// Runs the is archived row operation.
function isArchivedRow(row) {
  return Boolean(row && row.is_archived === true);
}



// Runs the exclude archived operation.
function excludeArchived(rows) {
  return (rows || []).filter((row) => !isArchivedRow(row));
}




// Runs the map archive schema error operation.
function mapArchiveSchemaError(err) {
  const msg = String((err && err.message) || '');
  if (/(is_archived|archived_at|archived_by)/i.test(msg) && /(column|schema cache|does not exist)/i.test(msg)) {
    const mapped = new Error(
      'Archive database columns are missing. Please run the migration supabase/migrations/20261202000000_add_archive_columns.sql in Supabase SQL Editor.'
    );
    mapped.status = 500;
    return mapped;
  }
  return err;
}

module.exports = {
  getArchivedByLabel,
  buildArchivePatch,
  buildRestorePatch,
  isArchivedRow,
  excludeArchived,
  mapArchiveSchemaError,
};
