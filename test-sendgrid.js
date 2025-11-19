// test-sendgrid.js
// Quick script to test SendGrid configuration
require('dotenv').config();
const { sendPasswordResetEmail } = require('./src/services/emailService');

async function testSendGrid() {
  console.log('🧪 Testing SendGrid configuration...\n');

  // Check environment variables
  console.log('Environment Check:');
  console.log('✓ EMAIL_PROVIDER:', process.env.EMAIL_PROVIDER);
  console.log('✓ SENDGRID_API_KEY:', process.env.SENDGRID_API_KEY ? 'Set (hidden)' : '❌ NOT SET');
  console.log('✓ SENDGRID_FROM_EMAIL:', process.env.SENDGRID_FROM_EMAIL || '❌ NOT SET');
  console.log('✓ FRONTEND_URL:', process.env.FRONTEND_URL || '❌ NOT SET');
  console.log('');

  // Validate configuration
  if (!process.env.SENDGRID_API_KEY) {
    console.error('❌ SENDGRID_API_KEY is not set in .env file');
    process.exit(1);
  }

  if (!process.env.SENDGRID_FROM_EMAIL) {
    console.error('❌ SENDGRID_FROM_EMAIL is not set in .env file');
    process.exit(1);
  }

  try {
    // Prompt for test email
    const readline = require('readline').createInterface({
      input: process.stdin,
      output: process.stdout
    });

    readline.question('Enter your email to receive test password reset: ', async (testEmail) => {
      console.log(`\n📧 Sending test password reset email to: ${testEmail}`);
      console.log('⏳ Please wait...\n');

      try {
        await sendPasswordResetEmail(
          testEmail,
          'Test User',
          'test-token-' + Date.now(),
          '127.0.0.1',
          15
        );

        console.log('✅ SUCCESS! Email sent via SendGrid');
        console.log('');
        console.log('Next steps:');
        console.log('1. Check your email inbox (and spam folder)');
        console.log('2. Verify the email looks good');
        console.log('3. Check SendGrid dashboard for delivery stats');
        console.log('   → https://app.sendgrid.com/email_activity');
        console.log('');
        console.log('If you don\'t see the email:');
        console.log('- Check spam/junk folder');
        console.log('- Verify sender email is verified in SendGrid');
        console.log('- Check SendGrid Activity Feed for errors');

      } catch (error) {
        console.error('❌ FAILED to send email');
        console.error('Error:', error.message);
        console.error('');
        console.error('Common issues:');
        console.error('1. Invalid API key - check SENDGRID_API_KEY in .env');
        console.error('2. Sender email not verified in SendGrid dashboard');
        console.error('3. Free tier daily limit reached (100 emails/day)');
        console.error('');
        console.error('Check SendGrid dashboard: https://app.sendgrid.com');
      }

      readline.close();
      process.exit(0);
    });

  } catch (error) {
    console.error('❌ Test failed:', error.message);
    process.exit(1);
  }
}

testSendGrid();