require('dotenv').config();
const authService = require('./src/services/auth.service');
const { pgPool } = require('./src/config/database');
const bcrypt = require('bcrypt');

(async () => {
  try {
    const loginResult = await authService.login('test_refresh@paynow.com', 'TestPassword123!', { ip: '127.0.0.1', userAgent: 'debug' });
    console.log('Logged in session id:', loginResult.session.id);
    const sessionRow = await pgPool.query('SELECT id, refresh_token_hash, access_token_family FROM sessions WHERE id = $1', [loginResult.session.id]);
    console.log('Session after login:', sessionRow.rows[0]);

    const originalRefresh = loginResult.tokens.refreshToken;
    const refreshResult = await authService.refreshToken(originalRefresh);
    console.log('Refreshed. New token returned.');
    const sessionRow2 = await pgPool.query('SELECT id, refresh_token_hash, access_token_family FROM sessions WHERE id = $1', [loginResult.session.id]);
    console.log('Session after refresh:', sessionRow2.rows[0]);

    // Try reuse
    try {
      await authService.refreshToken(originalRefresh);
      console.log('Reuse accepted (BAD)');
    } catch (e) {
      console.log('Reuse rejected (expected):', e.message);
    }

    const finalRow = await pgPool.query('SELECT id, is_active, refresh_token_hash FROM sessions WHERE id = $1', [loginResult.session.id]);
    console.log('Final session row:', finalRow.rows[0]);

    await pgPool.query('DELETE FROM sessions WHERE id = $1', [loginResult.session.id]);
    await pgPool.query("DELETE FROM users WHERE email = 'test_refresh@paynow.com'");
    await pgPool.end();
  } catch (err) {
    console.error('Debug error:', err);
    process.exit(1);
  }
})();
