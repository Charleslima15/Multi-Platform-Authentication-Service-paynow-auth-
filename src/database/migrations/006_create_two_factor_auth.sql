-- Migration: Create two_factor_auth table
-- File: migrations/006_create_two_factor_auth.sql

CREATE TABLE IF NOT EXISTS two_factor_auth (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    secret TEXT NOT NULL, -- Encrypted TOTP secret (base32 encoded)
    backup_codes TEXT[], -- Array of hashed backup codes
    enabled BOOLEAN DEFAULT FALSE, -- 2FA is only enabled after first successful verification
    verified_at TIMESTAMP WITH TIME ZONE, -- When user first verified the TOTP setup
    last_used_at TIMESTAMP WITH TIME ZONE, -- Last time 2FA was successfully used
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Index for quick lookups by user
CREATE INDEX idx_two_factor_auth_user_id ON two_factor_auth(user_id);

-- Index for enabled 2FA users (for analytics/security monitoring)
CREATE INDEX idx_two_factor_auth_enabled ON two_factor_auth(enabled) WHERE enabled = true;

-- Add comment for documentation
COMMENT ON TABLE two_factor_auth IS 'Stores TOTP secrets and backup codes for two-factor authentication';
COMMENT ON COLUMN two_factor_auth.secret IS 'Base32-encoded TOTP secret, should be encrypted at application level';
COMMENT ON COLUMN two_factor_auth.backup_codes IS 'Array of bcrypt-hashed backup codes for emergency access';
COMMENT ON COLUMN two_factor_auth.enabled IS 'False until user successfully verifies first TOTP code';
COMMENT ON COLUMN two_factor_auth.verified_at IS 'Timestamp of first successful TOTP verification';

-- Trigger to update updated_at timestamp (matches users table pattern)
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER update_two_factor_auth_updated_at 
    BEFORE UPDATE ON two_factor_auth
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();