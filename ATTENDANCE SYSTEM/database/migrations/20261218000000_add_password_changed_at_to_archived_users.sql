-- Database migration: updates the schema while preserving existing attendance data.
BEGIN;

ALTER TABLE public.archived_users
  ADD COLUMN IF NOT EXISTS password_changed_at TIMESTAMPTZ;

COMMIT;
