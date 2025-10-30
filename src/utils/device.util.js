/**
 * Device Information Extraction Utility
 * Parses user agent strings and request data for session fingerprinting
 * Used for security monitoring and suspicious activity detection
 */

/**
 * Extract device information from request
 * 
 * @param {Object} req - Express request object
 * @returns {Object} Device information
 */
function extractDeviceInfo(req) {
  const userAgent = req.headers['user-agent'] || '';
  const ip = extractIpAddress(req);

  return {
    userAgent,
    ip,
    deviceType: detectDeviceType(userAgent),
    deviceName: extractDeviceName(userAgent),
    browser: extractBrowser(userAgent),
    os: extractOS(userAgent)
  };
}

/**
 * Extract IP address from request
 * Handles proxies and load balancers
 * 
 * @param {Object} req - Express request object
 * @returns {string} IP address
 */
function extractIpAddress(req) {
  // Check common proxy headers (in order of precedence)
  const forwarded = req.headers['x-forwarded-for'];
  if (forwarded) {
    // x-forwarded-for can contain multiple IPs: "client, proxy1, proxy2"
    return forwarded.split(',')[0].trim();
  }

  const realIp = req.headers['x-real-ip'];
  if (realIp) {
    return realIp;
  }

  const cloudflareIp = req.headers['cf-connecting-ip'];
  if (cloudflareIp) {
    return cloudflareIp;
  }

  // Fallback to Express connection IP
  return req.ip || req.connection?.remoteAddress || 'unknown';
}

/**
 * Detect device type from user agent
 * 
 * @param {string} userAgent - User agent string
 * @returns {string} Device type: mobile, tablet, desktop
 */
function detectDeviceType(userAgent) {
  const ua = userAgent.toLowerCase();

  // Mobile detection
  if (/(android|webos|iphone|ipad|ipod|blackberry|iemobile|opera mini)/i.test(userAgent)) {
    // Tablet detection
    if (/(ipad|tablet|playbook|silk)|(android(?!.*mobile))/i.test(userAgent)) {
      return 'tablet';
    }
    return 'mobile';
  }

  return 'desktop';
}

/**
 * Extract device name from user agent
 * 
 * @param {string} userAgent - User agent string
 * @returns {string} Device name
 */
function extractDeviceName(userAgent) {
  const ua = userAgent.toLowerCase();

  // iPhone models
  if (ua.includes('iphone')) {
    return 'iPhone';
  }

  // iPad models
  if (ua.includes('ipad')) {
    return 'iPad';
  }

  // Android devices
  if (ua.includes('android')) {
    // Try to extract manufacturer (Samsung, Huawei, etc.)
    const androidMatch = userAgent.match(/\(([^)]+)\)/);
    if (androidMatch && androidMatch[1]) {
      const parts = androidMatch[1].split(';');
      if (parts.length > 1) {
        const devicePart = parts[1].trim();
        if (devicePart && !devicePart.toLowerCase().includes('android')) {
          return devicePart;
        }
      }
    }
    return 'Android Device';
  }

  // Windows devices
  if (ua.includes('windows')) {
    return 'Windows PC';
  }

  // Mac devices
  if (ua.includes('macintosh') || ua.includes('mac os')) {
    return 'Mac';
  }

  // Linux devices
  if (ua.includes('linux')) {
    return 'Linux PC';
  }

  return 'Unknown Device';
}

/**
 * Extract browser information from user agent
 * 
 * @param {string} userAgent - User agent string
 * @returns {string} Browser name and version
 */
function extractBrowser(userAgent) {
  const ua = userAgent.toLowerCase();

  // Edge (must check before Chrome since Edge contains "Chrome")
  if (ua.includes('edg/')) {
    const version = userAgent.match(/edg\/(\d+)/i);
    return version ? `Edge ${version[1]}` : 'Edge';
  }

  // Chrome
  if (ua.includes('chrome/')) {
    const version = userAgent.match(/chrome\/(\d+)/i);
    return version ? `Chrome ${version[1]}` : 'Chrome';
  }

  // Safari (must check after Chrome since Chrome contains "Safari")
  if (ua.includes('safari/') && !ua.includes('chrome')) {
    const version = userAgent.match(/version\/(\d+)/i);
    return version ? `Safari ${version[1]}` : 'Safari';
  }

  // Firefox
  if (ua.includes('firefox/')) {
    const version = userAgent.match(/firefox\/(\d+)/i);
    return version ? `Firefox ${version[1]}` : 'Firefox';
  }

  // Opera
  if (ua.includes('opr/') || ua.includes('opera/')) {
    const version = userAgent.match(/(?:opr|opera)\/(\d+)/i);
    return version ? `Opera ${version[1]}` : 'Opera';
  }

  // Samsung Internet
  if (ua.includes('samsungbrowser/')) {
    const version = userAgent.match(/samsungbrowser\/(\d+)/i);
    return version ? `Samsung Internet ${version[1]}` : 'Samsung Internet';
  }

  return 'Unknown Browser';
}

/**
 * Extract operating system from user agent
 * 
 * @param {string} userAgent - User agent string
 * @returns {string} Operating system name and version
 */
function extractOS(userAgent) {
  const ua = userAgent.toLowerCase();

  // iOS
  if (ua.includes('iphone') || ua.includes('ipad')) {
    const version = userAgent.match(/os (\d+)[._](\d+)/i);
    return version ? `iOS ${version[1]}.${version[2]}` : 'iOS';
  }

  // Android
  if (ua.includes('android')) {
    const version = userAgent.match(/android (\d+(?:\.\d+)?)/i);
    return version ? `Android ${version[1]}` : 'Android';
  }

  // Windows
  if (ua.includes('windows')) {
    if (ua.includes('windows nt 10.0')) return 'Windows 10/11';
    if (ua.includes('windows nt 6.3')) return 'Windows 8.1';
    if (ua.includes('windows nt 6.2')) return 'Windows 8';
    if (ua.includes('windows nt 6.1')) return 'Windows 7';
    return 'Windows';
  }

  // macOS
  if (ua.includes('mac os x')) {
    const version = userAgent.match(/mac os x (\d+)[._](\d+)/i);
    return version ? `macOS ${version[1]}.${version[2]}` : 'macOS';
  }

  // Linux
  if (ua.includes('linux')) {
    if (ua.includes('ubuntu')) return 'Ubuntu';
    if (ua.includes('fedora')) return 'Fedora';
    return 'Linux';
  }

  return 'Unknown OS';
}

/**
 * Generate device fingerprint hash
 * Creates a unique identifier for this device (not cryptographically secure)
 * Used for quick device recognition
 * 
 * @param {Object} deviceInfo - Device information object
 * @returns {string} Device fingerprint
 */
function generateDeviceFingerprint(deviceInfo) {
  const crypto = require('crypto');
  const components = [
    deviceInfo.userAgent,
    deviceInfo.browser,
    deviceInfo.os,
    deviceInfo.deviceType
  ].join('|');

  return crypto
    .createHash('sha256')
    .update(components)
    .digest('hex')
    .substring(0, 16); // First 16 chars sufficient for fingerprinting
}

module.exports = {
  extractDeviceInfo,
  extractIpAddress,
  detectDeviceType,
  extractDeviceName,
  extractBrowser,
  extractOS,
  generateDeviceFingerprint
};