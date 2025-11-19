-- Password Resets Table for PayNow Africa Auth Service
-- Purpose: Manage secure password reset tokens with expiration and one-time use

CREATE TABLE IF NOT EXISTS password_resets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    
    -- Security: Cryptographically random token (hashed in DB)
    token_hash VARCHAR(255) NOT NULL UNIQUE,
    
    -- Token expiration (15 minutes from creation)
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    
    -- One-time use enforcement
    used_at TIMESTAMP WITH TIME ZONE NULL,
    is_used BOOLEAN DEFAULT FALSE,
    
    -- Audit trail
    ip_address VARCHAR(45) NULL,
    user_agent TEXT NULL,
    
    -- Metadata
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Indexes for performance
CREATE INDEX IF NOT EXISTS idx_password_resets_user_id ON password_resets(user_id);
CREATE INDEX IF NOT EXISTS idx_password_resets_token_hash ON password_resets(token_hash);
CREATE INDEX IF NOT EXISTS idx_password_resets_expires_at ON password_resets(expires_at);

-- Composite index for common query pattern (finding valid tokens)
CREATE INDEX IF NOT EXISTS idx_password_resets_active ON password_resets(token_hash, expires_at, is_used) 
WHERE is_used = FALSE;

-- Auto-update timestamp trigger
CREATE OR REPLACE FUNCTION update_password_resets_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trigger_update_password_resets_timestamp
    BEFORE UPDATE ON password_resets
    FOR EACH ROW
    EXECUTE FUNCTION update_password_resets_updated_at();

-- Cleanup function to remove expired tokens (run via cron job)
CREATE OR REPLACE FUNCTION cleanup_expired_password_resets()
RETURNS INTEGER AS $$
DECLARE
    deleted_count INTEGER;
BEGIN
    DELETE FROM password_resets 
    WHERE expires_at < CURRENT_TIMESTAMP - INTERVAL '24 hours'
    OR (is_used = TRUE AND updated_at < CURRENT_TIMESTAMP - INTERVAL '7 days');
    
    GET DIAGNOSTICS deleted_count = ROW_COUNT;
    RETURN deleted_count;
END;
$$ LANGUAGE plpgsql;

-- Comments for documentation
COMMENT ON TABLE password_resets IS 'Stores secure password reset tokens with expiration and one-time use enforcement';
COMMENT ON COLUMN password_resets.token_hash IS 'SHA-256 hash of the reset token (never store plain tokens)';
COMMENT ON COLUMN password_resets.expires_at IS 'Token expiration time (typically 15 minutes from creation)';
COMMENT ON COLUMN password_resets.is_used IS 'Prevents token reuse after successful password reset';
COMMENT ON COLUMN password_resets.ip_address IS 'IP address that requested the reset (for audit trail)';
COMMENT ON COLUMN password_resets.user_agent IS 'Browser/device info for security monitoring';