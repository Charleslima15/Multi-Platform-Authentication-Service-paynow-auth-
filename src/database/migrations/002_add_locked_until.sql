-- Migration: Add locked_until column to users table
-- Date: 2025-10-27

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name='users' AND column_name='locked_until'
    ) THEN
        ALTER TABLE users
        ADD COLUMN locked_until TIMESTAMP WITH TIME ZONE;
    END IF;
END$$;

COMMENT ON COLUMN users.locked_until IS 'Temporary lockout timestamp for brute-force protection';
