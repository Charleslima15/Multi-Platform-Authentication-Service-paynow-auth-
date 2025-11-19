// test-email-direct.js
// Direct test of email sending function
require('dotenv').config();
const { sendPasswordResetEmail } = require('./src/services/emailService');

async function testEmailDirect() {
    console.log('🧪 Testing Password Reset Email Directly\n');

    // Check configuration
    console.log('Configuration Check:');
    console.log('✓ EMAIL_PROVIDER:', process.env.EMAIL_PROVIDER);
    console.log('✓ SENDGRID_API_KEY:', process.env.SENDGRID_API_KEY ? 'Set ✅' : '❌ NOT SET');
    console.log('✓ SENDGRID_FROM_EMAIL:', process.env.SENDGRID_FROM_EMAIL || '❌ NOT SET');
    console.log('✓ FRONTEND_URL:', process.env.FRONTEND_URL || '❌ NOT SET');
    console.log('');

    const testEmail = 'kehbuma185@gmail.com'; // Your email
    const testToken = 'test-token-' + Date.now();
    
    console.log(`📧 Sending test email to: ${testEmail}`);
    console.log(`🔑 Test token: ${testToken}`);
    console.log('⏳ Please wait...\n');

    try {
        const startTime = Date.now();
        
        await sendPasswordResetEmail(
            testEmail,
            'Test User',
            testToken,
            '127.0.0.1',
            15
        );

        const duration = Date.now() - startTime;
        
        console.log(`✅ SUCCESS! Email sent in ${duration}ms`);
        console.log('');
        console.log('Next steps:');
        console.log('1. Check your email inbox: kehbuma185@gmail.com');
        console.log('2. Check spam folder if not in inbox');
        console.log('3. Check SendGrid dashboard: https://app.sendgrid.com/email_activity');
        console.log('');
        console.log('If you see this SUCCESS message but no email arrives:');
        console.log('- SendGrid may be processing it (can take 1-2 minutes)');
        console.log('- Check SendGrid Activity Feed for delivery status');
        console.log('- Verify sender email is verified in SendGrid');
        
    } catch (error) {
        console.error('❌ FAILED to send email');
        console.error('Error:', error.message);
        console.error('');
        
        if (error.message.includes('API key')) {
            console.error('💡 Solution: Check your SENDGRID_API_KEY in .env file');
        } else if (error.message.includes('verified')) {
            console.error('💡 Solution: Verify your sender email in SendGrid dashboard');
        } else if (error.message.includes('rate limit')) {
            console.error('💡 Solution: You\'ve hit SendGrid\'s daily limit (100 emails/day on free tier)');
        } else {
            console.error('💡 Check the full error above for details');
        }
        
        console.error('');
        console.error('Full error details:');
        console.error(error);
    }

    process.exit(0);
}

testEmailDirect();