// src/validators/auth.validator.js
// Input validation rules for authentication endpoints
const { body, validationResult } = require('express-validator');

class AuthValidator {
  /**
   * Validation rules for user registration
   * Supports both email and phone registration
   */
  static register() {
    return [
      // Email validation (optional but must be valid if provided)
      body('email')
        .optional()
        .trim()
        .isEmail()
        .withMessage('Invalid email format')
        .normalizeEmail()
        .isLength({ max: 255 })
        .withMessage('Email must not exceed 255 characters'),
      
      // Phone validation (optional but must be valid if provided)
      body('phone')
        .optional()
        .trim()
        .matches(/^\+[1-9]\d{1,14}$/)
        .withMessage('Phone must be in E.164 format (e.g., +2348012345678)'),
      
      // Custom validation: At least email OR phone required
      body().custom((value, { req }) => {
        if (!req.body.email && !req.body.phone) {
          throw new Error('Either email or phone number is required');
        }
        return true;
      }),
      
      // Password validation (required, strong password)
      body('password')
        .trim()
        .notEmpty()
        .withMessage('Password is required')
        .isLength({ min: 8 })
        .withMessage('Password must be at least 8 characters long')
        .matches(/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]/)
        .withMessage('Password must contain at least one uppercase letter, one lowercase letter, one number, and one special character (@$!%*?&)'),
      
      // First name validation (optional)
      body('firstName')
        .optional()
        .trim()
        .isLength({ min: 1, max: 100 })
        .withMessage('First name must be between 1 and 100 characters')
        .matches(/^[a-zA-Z\s'-]+$/)
        .withMessage('First name can only contain letters, spaces, hyphens, and apostrophes'),
      
      // Last name validation (optional)
      body('lastName')
        .optional()
        .trim()
        .isLength({ min: 1, max: 100 })
        .withMessage('Last name must be between 1 and 100 characters')
        .matches(/^[a-zA-Z\s'-]+$/)
        .withMessage('Last name can only contain letters, spaces, hyphens, and apostrophes'),
      
      // Country code validation (required)
      body('countryCode')
        .trim()
        .notEmpty()
        .withMessage('Country code is required')
        .isIn(['NG', 'KE', 'ZA', 'GH', 'TZ'])
        .withMessage('Country code must be one of: NG, KE, ZA, GH, TZ')
        .toUpperCase()
    ];
  }

  /**
   * Validation rules for OTP verification
   */
  static verifyOTP() {
    return [
      // Email or Phone (one required)
      body('email')
        .optional()
        .trim()
        .isEmail()
        .withMessage('Invalid email format')
        .normalizeEmail(),
      
      body('phone')
        .optional()
        .trim()
        .matches(/^\+[1-9]\d{1,14}$/)
        .withMessage('Phone must be in E.164 format'),
      
      // Custom validation: At least email OR phone required
      body().custom((value, { req }) => {
        if (!req.body.email && !req.body.phone) {
          throw new Error('Either email or phone number is required');
        }
        return true;
      }),
      
      // OTP code validation (required, 6 digits)
      body('otp')
        .trim()
        .notEmpty()
        .withMessage('OTP code is required')
        .isLength({ min: 6, max: 6 })
        .withMessage('OTP must be exactly 6 digits')
        .isNumeric()
        .withMessage('OTP must contain only numbers')
    ];
  }

  /**
   * Validation rules for OTP resend
   */
  static resendOTP() {
    return [
      // Email or Phone (one required)
      body('email')
        .optional()
        .trim()
        .isEmail()
        .withMessage('Invalid email format')
        .normalizeEmail(),
      
      body('phone')
        .optional()
        .trim()
        .matches(/^\+[1-9]\d{1,14}$/)
        .withMessage('Phone must be in E.164 format'),
      
      // Custom validation: At least email OR phone required
      body().custom((value, { req }) => {
        if (!req.body.email && !req.body.phone) {
          throw new Error('Either email or phone number is required');
        }
        return true;
      })
    ];
  }

  /**
   * Validation rules for login
   * UPDATED: Changed from email/phone to identifier field
   * Phase 3: Matches the login endpoint expecting { identifier, password }
   */
  static login() {
    return [
      body('identifier')
        .trim()
        .notEmpty()
        .withMessage('Email or phone number is required')
        .custom((value) => {
          // Check if it's a valid email or phone format
          const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
          const phoneRegex = /^\+?[1-9]\d{1,14}$/;
          
          if (!emailRegex.test(value) && !phoneRegex.test(value)) {
            throw new Error('Must be a valid email or phone number');
          }
          return true;
        }),
      
      body('password')
        .trim()
        .notEmpty()
        .withMessage('Password is required')
        .isLength({ min: 8 })
        .withMessage('Password must be at least 8 characters')
    ];
  }

  /**
   * Middleware to check validation results and return errors
   * Use this after validation rules in route definitions
   */
  static validate(req, res, next) {
    const errors = validationResult(req);
    
    if (!errors.isEmpty()) {
      // Format errors for consistent API response
      const formattedErrors = errors.array().map(error => ({
        field: error.path || error.param,
        message: error.msg
      }));
      
      return res.status(400).json({
        success: false,
        message: 'Validation failed',
        errors: formattedErrors
      });
    }
    
    next();
  }
}

module.exports = AuthValidator;


// // src/validators/auth.validator.js
// // Input validation rules for authentication endpoints
// const { body, validationResult } = require('express-validator');

// class AuthValidator {
//   /**
//    * Validation rules for user registration
//    * Supports both email and phone registration
//    */
//   static register() {
//     return [
//       // Email validation (optional but must be valid if provided)
//       body('email')
//         .optional()
//         .trim()
//         .isEmail()
//         .withMessage('Invalid email format')
//         .normalizeEmail()
//         .isLength({ max: 255 })
//         .withMessage('Email must not exceed 255 characters'),

//       // Phone validation (optional but must be valid if provided)
//       body('phone')
//         .optional()
//         .trim()
//         .matches(/^\+[1-9]\d{1,14}$/)
//         .withMessage('Phone must be in E.164 format (e.g., +2348012345678)'),

//       // Custom validation: At least email OR phone required
//       body().custom((value, { req }) => {
//         if (!req.body.email && !req.body.phone) {
//           throw new Error('Either email or phone number is required');
//         }
//         return true;
//       }),

//       // Password validation (required, strong password)
//       body('password')
//         .trim()
//         .notEmpty()
//         .withMessage('Password is required')
//         .isLength({ min: 8 })
//         .withMessage('Password must be at least 8 characters long')
//         .matches(/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]/)
//         .withMessage('Password must contain at least one uppercase letter, one lowercase letter, one number, and one special character (@$!%*?&)'),

//       // First name validation (optional)
//       body('firstName')
//         .optional()
//         .trim()
//         .isLength({ min: 1, max: 100 })
//         .withMessage('First name must be between 1 and 100 characters')
//         .matches(/^[a-zA-Z\s'-]+$/)
//         .withMessage('First name can only contain letters, spaces, hyphens, and apostrophes'),

//       // Last name validation (optional)
//       body('lastName')
//         .optional()
//         .trim()
//         .isLength({ min: 1, max: 100 })
//         .withMessage('Last name must be between 1 and 100 characters')
//         .matches(/^[a-zA-Z\s'-]+$/)
//         .withMessage('Last name can only contain letters, spaces, hyphens, and apostrophes'),

//       // Country code validation (required)
//       body('countryCode')
//         .trim()
//         .notEmpty()
//         .withMessage('Country code is required')
//         .isIn(['NG', 'KE', 'ZA', 'GH', 'TZ'])
//         .withMessage('Country code must be one of: NG, KE, ZA, GH, TZ')
//         .toUpperCase()
//     ];
//   }

//   /**
//    * Validation rules for OTP verification
//    */
//   static verifyOTP() {
//     return [
//       // Email or Phone (one required)
//       body('email')
//         .optional()
//         .trim()
//         .isEmail()
//         .withMessage('Invalid email format')
//         .normalizeEmail(),

//       body('phone')
//         .optional()
//         .trim()
//         .matches(/^\+[1-9]\d{1,14}$/)
//         .withMessage('Phone must be in E.164 format'),

//       // Custom validation: At least email OR phone required
//       body().custom((value, { req }) => {
//         if (!req.body.email && !req.body.phone) {
//           throw new Error('Either email or phone number is required');
//         }
//         return true;
//       }),

//       // OTP code validation (required, 6 digits)
//       body('otp')
//         .trim()
//         .notEmpty()
//         .withMessage('OTP code is required')
//         .isLength({ min: 6, max: 6 })
//         .withMessage('OTP must be exactly 6 digits')
//         .isNumeric()
//         .withMessage('OTP must contain only numbers')
//     ];
//   }

//   /**
//    * Validation rules for OTP resend
//    */
//   static resendOTP() {
//     return [
//       // Email or Phone (one required)
//       body('email')
//         .optional()
//         .trim()
//         .isEmail()
//         .withMessage('Invalid email format')
//         .normalizeEmail(),

//       body('phone')
//         .optional()
//         .trim()
//         .matches(/^\+[1-9]\d{1,14}$/)
//         .withMessage('Phone must be in E.164 format'),

//       // Custom validation: At least email OR phone required
//       body().custom((value, { req }) => {
//         if (!req.body.email && !req.body.phone) {
//           throw new Error('Either email or phone number is required');
//         }
//         return true;
//       })
//     ];
//   }

//   /**
//    * Validation rules for login
//    */
//   static login() {
//     return [
//       // Email or Phone (one required)
//       body('email')
//         .optional()
//         .trim()
//         .isEmail()
//         .withMessage('Invalid email format')
//         .normalizeEmail(),

//       body('phone')
//         .optional()
//         .trim()
//         .matches(/^\+[1-9]\d{1,14}$/)
//         .withMessage('Phone must be in E.164 format'),

//       // Custom validation: At least email OR phone required
//       body().custom((value, { req }) => {
//         if (!req.body.email && !req.body.phone) {
//           throw new Error('Either email or phone number is required');
//         }
//         return true;
//       }),

//       // Password validation (required)
//       body('password')
//         .trim()
//         .notEmpty()
//         .withMessage('Password is required')
//     ];
//   }

//   /**
//    * Middleware to check validation results and return errors
//    * Use this after validation rules in route definitions
//    */
//   static validate(req, res, next) {
//     const errors = validationResult(req);
    
//     if (!errors.isEmpty()) {
//       // Format errors for consistent API response
//       const formattedErrors = errors.array().map(error => ({
//         field: error.path || error.param,
//         message: error.msg
//       }));

//       return res.status(400).json({
//         success: false,
//         message: 'Validation failed',
//         errors: formattedErrors
//       });
//     }

//     next();
//   }
// }

// module.exports = AuthValidator;