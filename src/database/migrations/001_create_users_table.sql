-- Migration: Create users and refresh_tokens tables for PayNow Africa Auth Service
-- Enhanced version combining both schemas
-- Phase 2-4: User Registration, Authentication, 2FA, KYC
-- Date: 2025-10-27

-- Create users table
CREATE TABLE IF NOT EXISTS users (
    -- Primary identifier
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Authentication credentials (at least one required)
    email VARCHAR(255) UNIQUE,
    phone VARCHAR(20) UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    
    -- User profile
    first_name VARCHAR(100),
    last_name VARCHAR(100),
    country_code VARCHAR(2) NOT NULL, -- ISO 3166-1 alpha-2: NG, KE, ZA, GH, TZ
    
    
    -- Verification status
    is_email_verified BOOLEAN DEFAULT FALSE,
    is_phone_verified BOOLEAN DEFAULT FALSE,
    
    -- 2FA / TOTP (Phase 4)
    is_2fa_enabled BOOLEAN DEFAULT FALSE,
    totp_secret VARCHAR(255),
    
    -- KYC (Phase 5)
    kyc_status VARCHAR(20) DEFAULT 'pending', -- pending, submitted, verified, rejected
    kyc_data JSONB,
    
    -- Account management
    account_status VARCHAR(20) DEFAULT 'active', -- active, suspended, closed
    failed_login_attempts INT DEFAULT 0,
    locked_until TIMESTAMP WITH TIME ZONE,
    
    -- Security tracking
    last_login_at TIMESTAMP WITH TIME ZONE,
    password_changed_at TIMESTAMP WITH TIME ZONE,
    
    -- Timestamps
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    
    -- Constraints
    CONSTRAINT users_contact_check CHECK (
        email IS NOT NULL OR phone IS NOT NULL
    ),
    CONSTRAINT users_email_format CHECK (
        email IS NULL OR email ~* '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$'
    ),
    CONSTRAINT users_phone_format CHECK (
        phone IS NULL OR phone ~* '^\+[1-9]\d{1,14}$'
    ),
    CONSTRAINT users_country_code_check CHECK (
        country_code IN ('NG', 'KE', 'ZA', 'GH', 'TZ')
    ),
    CONSTRAINT users_kyc_status_check CHECK (
        kyc_status IN ('pending', 'submitted', 'verified', 'rejected')
    ),
    CONSTRAINT users_account_status_check CHECK (
        account_status IN ('active', 'suspended', 'closed')
    )
);

-- Create indexes for performance
CREATE INDEX idx_users_email ON users(email) WHERE email IS NOT NULL;
CREATE INDEX idx_users_phone ON users(phone) WHERE phone IS NOT NULL;
CREATE INDEX idx_users_country ON users(country_code);
CREATE INDEX idx_users_status ON users(account_status);
CREATE INDEX idx_users_kyc_status ON users(kyc_status);
CREATE INDEX idx_users_created ON users(created_at DESC);
CREATE INDEX idx_users_active_verified ON users(account_status, is_email_verified, is_phone_verified) 
    WHERE account_status = 'active';

-- Create updated_at trigger function
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Create trigger for users table
CREATE TRIGGER update_users_updated_at 
    BEFORE UPDATE ON users
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

-- Create refresh tokens table
CREATE TABLE IF NOT EXISTS refresh_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash VARCHAR(255) NOT NULL UNIQUE,
    
    -- Device and security tracking
    device_info TEXT,
    user_agent TEXT,
    ip_address INET,
    
    -- Token management
    is_revoked BOOLEAN DEFAULT FALSE,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Indexes for refresh_tokens
CREATE INDEX idx_refresh_tokens_user ON refresh_tokens(user_id);
CREATE INDEX idx_refresh_tokens_expires ON refresh_tokens(expires_at);
CREATE INDEX idx_refresh_tokens_revoked ON refresh_tokens(is_revoked, expires_at);
CREATE INDEX idx_refresh_tokens_hash ON refresh_tokens(token_hash);

-- Add table comments for documentation
COMMENT ON TABLE users IS 'Core users table for PayNow Africa multi-platform authentication';
COMMENT ON COLUMN users.email IS 'User email address (optional, must have email OR phone)';
COMMENT ON COLUMN users.phone IS 'User phone in E.164 format (optional, must have email OR phone)';
COMMENT ON COLUMN users.country_code IS 'ISO 3166-1 alpha-2 for African markets (NG, KE, ZA, GH, TZ)';
COMMENT ON COLUMN users.kyc_data IS 'JSONB storage for KYC documents, verification data, and metadata';
COMMENT ON COLUMN users.totp_secret IS 'Base32 encoded TOTP secret for 2FA (encrypted at application layer)';
COMMENT ON COLUMN users.locked_until IS 'Temporary lockout timestamp for brute-force protection';

COMMENT ON TABLE refresh_tokens IS 'JWT refresh tokens for session management';
COMMENT ON COLUMN refresh_tokens.token_hash IS 'SHA256 hash of refresh token for secure storage';
COMMENT ON COLUMN refresh_tokens.is_revoked IS 'Manual revocation flag for logout/security events';

-- Verification queries (run after migration)
-- SELECT table_name, column_name, data_type, is_nullable, column_default
-- FROM information_schema.columns 
-- WHERE table_name IN ('users', 'refresh_tokens')
-- ORDER BY table_name, ordinal_position;

-- SELECT * FROM pg_indexes WHERE tablename IN ('users', 'refresh_tokens');