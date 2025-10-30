-- Migration: Create sessions table for JWT refresh token management
-- Purpose: Track active user sessions across multiple devices with device fingerprinting

CREATE TABLE IF NOT EXISTS sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    
    -- Token Management
    refresh_token_hash VARCHAR(255) NOT NULL UNIQUE,
    access_token_family VARCHAR(255), -- For rotation detection (prevent token reuse attacks)
    
    -- Device Fingerprinting
    device_type VARCHAR(50), -- 'mobile', 'desktop', 'tablet'
    device_name VARCHAR(255), -- 'iPhone 13', 'Chrome on Windows'
    browser VARCHAR(100), -- 'Chrome 120', 'Safari 17'
    os VARCHAR(100), -- 'iOS 17', 'Windows 11', 'Android 14'
    ip_address INET, -- Store as PostgreSQL INET type for efficient querying
    user_agent TEXT, -- Full user agent string for detailed analysis
    
    -- Geolocation (optional - for suspicious login detection)
    country_code VARCHAR(2), -- 'NG', 'KE', 'ZA'
    city VARCHAR(100),
    
    -- Session Lifecycle
    last_activity_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    is_active BOOLEAN DEFAULT TRUE,
    
    -- Timestamps
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Indexes for Performance
-- Most common query: Find active sessions for a user
CREATE INDEX idx_sessions_user_id ON sessions(user_id) WHERE is_active = TRUE;

-- Lookup session by refresh token during token refresh
CREATE INDEX idx_sessions_refresh_token_hash ON sessions(refresh_token_hash);

-- Cleanup expired sessions efficiently
CREATE INDEX idx_sessions_expires_at ON sessions(expires_at) WHERE is_active = TRUE;

-- Security audit: Find sessions from specific IP
CREATE INDEX idx_sessions_ip_address ON sessions(ip_address);

-- Detect suspicious activity: Multiple sessions from different countries
CREATE INDEX idx_sessions_user_country ON sessions(user_id, country_code) WHERE is_active = TRUE;

-- Auto-update updated_at timestamp
CREATE OR REPLACE FUNCTION update_sessions_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER sessions_updated_at_trigger
    BEFORE UPDATE ON sessions
    FOR EACH ROW
    EXECUTE FUNCTION update_sessions_updated_at();

-- Comments for documentation
COMMENT ON TABLE sessions IS 'Stores active user sessions with device fingerprinting for JWT refresh token management';
COMMENT ON COLUMN sessions.refresh_token_hash IS 'Bcrypt hash of refresh token - never store tokens in plaintext';
COMMENT ON COLUMN sessions.access_token_family IS 'UUID linking access/refresh token pairs - detects token reuse attacks';
COMMENT ON COLUMN sessions.ip_address IS 'User IP address at session creation - for suspicious login detection';
COMMENT ON COLUMN sessions.expires_at IS 'When refresh token expires - typically 7 days from creation';
COMMENT ON COLUMN sessions.is_active IS 'FALSE when user logs out or admin revokes session';