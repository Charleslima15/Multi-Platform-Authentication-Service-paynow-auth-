# 🔐 PayNow Africa - Multi-Platform Authentication Service

A production-ready authentication and user management system for PayNow Africa, supporting users across Nigeria, Kenya, South Africa, Ghana, and Tanzania.

## 🌍 Supported Countries

- 🇳🇬 Nigeria (NG)
- 🇰🇪 Kenya (KE)
- 🇿🇦 South Africa (ZA)
- 🇬🇭 Ghana (GH)
- 🇹🇿 Tanzania (TZ)

## ✨ Features

### Phase 1: Foundation ✅
- Express.js server with security middleware (Helmet, CORS)
- PostgreSQL connection pooling
- Redis for caching and rate limiting
- Winston logging (file + console)
- Health check endpoint
- Environment-based configuration

### Phase 2: Registration & Verification ✅
- Email and phone number registration
- OTP generation and verification
- Password strength validation
- Rate limiting (IP-based)
- Mock notification providers (Email/SMS)
- Multi-attempt OTP resend with cooldown

### Phase 3: Authentication & JWT ✅ (In Progress)
- [x] JWT token generation (access + refresh)
- [x] Login endpoint with device fingerprinting
- [x] Session management in database
- [ ] Token refresh mechanism
- [ ] Authentication middleware
- [ ] Logout endpoint
- [ ] Token blacklist (Redis)
- [ ] Protected routes

### Phase 4: Password Management (Coming Soon)
- Password reset flow
- Forgot password endpoint
- Password change (authenticated users)
- Password history tracking

### Phase 5: 2FA (Coming Soon)
- TOTP-based 2FA
- QR code generation
- Backup codes

### Phase 6: KYC Integration (Coming Soon)
- Document upload
- Identity verification
- KYC status tracking

## 🛠️ Tech Stack

- **Runtime**: Node.js 18+
- **Framework**: Express.js
- **Database**: PostgreSQL 14
- **Cache**: Redis 7
- **Authentication**: JWT (jsonwebtoken), bcrypt
- **Validation**: express-validator
- **Security**: helmet, cors, rate-limit-redis
- **Logging**: Winston
- **Environment**: Chromebook (8GB RAM, 20GB storage)

## 📁 Project Structure

```
paynow-auth/
├── src/
│   ├── config/
│   │   ├── database.js          # PostgreSQL & Redis setup
│   │   └── logger.js            # Winston logger config
│   ├── controllers/
│   │   └── auth.controller.js   # Auth request handlers
│   ├── middleware/
│   │   ├── rateLimiter.js       # Rate limiting config
│   │   └── errorHandler.js      # Global error handler
│   ├── models/
│   │   └── User.js              # User database model
│   ├── routes/
│   │   └── auth.routes.js       # Auth endpoints
│   ├── services/
│   │   ├── jwt.service.js       # JWT token management
│   │   ├── auth.service.js      # Login business logic
│   │   └── notifications.js     # Email/SMS sending
│   ├── utils/
│   │   ├── otp.js               # OTP generation/verification
│   │   └── device.util.js       # Device fingerprinting
│   ├── validators/
│   │   └── auth.validator.js    # Input validation rules
│   ├── app.js                   # Express app configuration
│   └── server.js                # Server entry point
├── migrations/
│   ├── 001_create_users_table.sql
│   ├── 002_create_otps_table.sql
│   └── 003_create_sessions_table.sql
├── logs/                        # Application logs (gitignored)
├── .env.example                 # Example environment variables
├── .gitignore
├── package.json
└── README.md
```

## 🚀 Getting Started

### Prerequisites

- Node.js 18+ installed
- PostgreSQL 14+ installed
- Redis 7+ installed
- Docker (optional, for containerized databases)

### Installation

1. **Clone the repository**
   ```bash
   git clone https://github.com/YOUR_USERNAME/paynow-auth.git
   cd paynow-auth
   ```

2. **Install dependencies**
   ```bash
   npm install
   ```

3. **Set up environment variables**
   ```bash
   cp .env.example .env
   nano .env
   # Fill in your configuration
   ```

4. **Set up PostgreSQL database**
   ```bash
   # Create database
   createdb paynow_auth_dev
   
   # Run migrations
   psql -U your_user -d paynow_auth_dev -f migrations/001_create_users_table.sql
   psql -U your_user -d paynow_auth_dev -f migrations/002_create_otps_table.sql
   psql -U your_user -d paynow_auth_dev -f migrations/003_create_sessions_table.sql
   ```

5. **Start Redis**
   ```bash
   redis-server
   # Or with Docker:
   docker run -d -p 6379:6379 redis:7-alpine
   ```

6. **Generate JWT secrets**
   ```bash
   node -e "console.log('JWT_ACCESS_SECRET=' + require('crypto').randomBytes(64).toString('hex'))"
   node -e "console.log('JWT_REFRESH_SECRET=' + require('crypto').randomBytes(64).toString('hex'))"
   # Add the output to your .env file
   ```

7. **Start the development server**
   ```bash
   npm run dev
   ```

8. **Verify installation**
   ```bash
   curl http://localhost:3000/health
   # Should return: {"success":true,"message":"PayNow Africa Auth API is running"}
   ```

## 📚 API Documentation

### Base URL
```
http://localhost:3000/api/v1
```

### Endpoints

#### Health Check
```http
GET /health
```
Returns service status.

#### Register User
```http
POST /api/v1/auth/register
Content-Type: application/json

{
  "email": "user@example.com",
  "phone": "+2348012345678",
  "password": "SecurePass123!",
  "firstName": "John",
  "lastName": "Doe",
  "countryCode": "NG"
}
```

#### Verify OTP
```http
POST /api/v1/auth/verify-otp
Content-Type: application/json

{
  "email": "user@example.com",
  "otp": "123456"
}
```

#### Login
```http
POST /api/v1/auth/login
Content-Type: application/json
User-Agent: Mozilla/5.0 (...)

{
  "identifier": "user@example.com",
  "password": "SecurePass123!"
}
```

**Response:**
```json
{
  "success": true,
  "message": "Login successful",
  "data": {
    "user": {
      "id": "uuid",
      "email": "user@example.com",
      "phone": "+2348012345678",
      "is_email_verified": true,
      "is_phone_verified": false
    },
    "accessToken": "eyJhbGciOiJI...",
    "tokenType": "Bearer",
    "expiresIn": 900,
    "session": {
      "id": "session-uuid",
      "deviceType": "desktop",
      "deviceName": "Windows PC",
      "createdAt": "2025-10-29T..."
    }
  }
}
```

**Note:** Refresh token is set as an httpOnly cookie.

## 🔒 Security Features

- **Password Hashing**: bcrypt with salt rounds
- **JWT Tokens**: Separate access (15min) and refresh (7 days) tokens
- **Rate Limiting**: IP-based limits on all endpoints
- **Device Fingerprinting**: Track sessions by device, browser, OS, IP
- **httpOnly Cookies**: Refresh tokens not accessible via JavaScript
- **Input Validation**: express-validator on all inputs
- **Security Headers**: Helmet.js for HTTP security headers
- **CORS**: Configured for specific origins

## 🧪 Testing

```bash
# Run tests (coming soon)
npm test

# Test registration flow
./test-scripts/test-registration.sh

# Test login flow
./test-scripts/test-login.sh
```

## 📊 Database Schema

### users
- id (UUID, PK)
- email, phone
- password_hash
- is_email_verified, is_phone_verified
- first_name, last_name, country_code
- kyc_status, account_status
- created_at, updated_at

### sessions
- id (UUID, PK)
- user_id (FK → users)
- refresh_token_hash, access_token_family
- device_type, device_name, browser, os, ip_address
- expires_at, is_active
- created_at, updated_at

### otps
- id, identifier (email/phone), code, type
- verified, expires_at
- created_at

## 🤝 Contributing

This is a private project for PayNow Africa. Contact the team for contribution guidelines.

## 📝 License

Proprietary - PayNow Africa © 2025

## 👥 Team

- **Developer**: [Your Name]
- **Organization**: PayNow Africa

## 📧 Contact

For questions or issues, contact: dev@paynow.africa

---

**Status**: 🚧 Phase 3 in progress - Login & JWT authentication complete