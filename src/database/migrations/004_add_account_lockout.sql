-- migrations/006_add_account_lockout.sql
-- Add account lockout tracking to users table

-- Add new columns for account lockout
ALTER TABLE users
ADD COLUMN IF NOT EXISTS failed_login_attempts INTEGER DEFAULT 0,
ADD COLUMN IF NOT EXISTS locked_until TIMESTAMP,
ADD COLUMN IF NOT EXISTS last_failed_login TIMESTAMP,
ADD COLUMN IF NOT EXISTS lockout_reason VARCHAR(255);

-- Add index for efficient lockout checks (only if it doesn't exist)
DO $$ 
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_indexes 
        WHERE indexname = 'idx_users_locked_until' 
        AND tablename = 'users'
    ) THEN
        CREATE INDEX idx_users_locked_until 
        ON users(locked_until) 
        WHERE locked_until IS NOT NULL;
    END IF;
END $$;

-- Add index for failed login tracking (only if it doesn't exist)
DO $$ 
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_indexes 
        WHERE indexname = 'idx_users_failed_attempts' 
        AND tablename = 'users'
    ) THEN
        CREATE INDEX idx_users_failed_attempts 
        ON users(failed_login_attempts) 
        WHERE failed_login_attempts > 0;
    END IF;
END $$;

-- Create security_events table for audit logging
CREATE TABLE IF NOT EXISTS security_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID REFERENCES users(id) ON DELETE CASCADE,
  event_type VARCHAR(50) NOT NULL, -- 'login_failed', 'account_locked', 'account_unlocked', 'suspicious_activity'
  severity VARCHAR(20) NOT NULL, -- 'low', 'medium', 'high', 'critical'
  ip_address VARCHAR(45), -- IPv4 or IPv6
  user_agent TEXT,
  details JSONB, -- Additional context (device, location, reason, etc.)
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Indexes for security_events (with IF NOT EXISTS)
CREATE INDEX IF NOT EXISTS idx_security_events_user_id ON security_events(user_id);
CREATE INDEX IF NOT EXISTS idx_security_events_type ON security_events(event_type);
CREATE INDEX IF NOT EXISTS idx_security_events_severity ON security_events(severity);
CREATE INDEX IF NOT EXISTS idx_security_events_created_at ON security_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_ip ON security_events(ip_address);

-- Create composite index for common queries (with IF NOT EXISTS)
CREATE INDEX IF NOT EXISTS idx_security_events_user_type_date 
ON security_events(user_id, event_type, created_at DESC);

-- Comment the table and columns
COMMENT ON TABLE security_events IS 'Audit log for security-related events';
COMMENT ON COLUMN users.failed_login_attempts IS 'Count of consecutive failed login attempts';
COMMENT ON COLUMN users.locked_until IS 'Account is locked until this timestamp (NULL = not locked)';
COMMENT ON COLUMN users.last_failed_login IS 'Timestamp of the most recent failed login attempt';
COMMENT ON COLUMN users.lockout_reason IS 'Reason for account lockout (e.g., "too_many_attempts", "suspicious_activity")';

-- Create function to automatically unlock expired accounts
CREATE OR REPLACE FUNCTION unlock_expired_accounts()
RETURNS void AS $$
BEGIN
  UPDATE users
  SET 
    locked_until = NULL,
    failed_login_attempts = 0,
    lockout_reason = NULL
  WHERE 
    locked_until IS NOT NULL 
    AND locked_until <= NOW();
END;
$$ LANGUAGE plpgsql;