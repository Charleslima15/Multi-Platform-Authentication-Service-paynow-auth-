require('dotenv').config();
const { Pool } = require('pg');
const Redis = require('ioredis');

// Test PostgreSQL connection
async function testPostgres() {
  const pool = new Pool({
    host: process.env.DB_HOST,
    port: process.env.DB_PORT,
    database: process.env.DB_NAME,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
  });

  try {
    const result = await pool.query('SELECT NOW()');
    console.log('✅ PostgreSQL connected successfully!');
    console.log('   Server time:', result.rows[0].now);
    await pool.end();
    return true;
  } catch (error) {
    console.error('❌ PostgreSQL connection failed:', error.message);
    return false;
  }
}

// Test Redis connection
async function testRedis() {
  const redis = new Redis({
    host: process.env.REDIS_HOST,
    port: process.env.REDIS_PORT,
  });

  try {
    await redis.set('test_key', 'Hello PayNow!');
    const value = await redis.get('test_key');
    await redis.del('test_key');
    
    console.log('✅ Redis connected successfully!');
    console.log('   Test value:', value);
    redis.disconnect();
    return true;
  } catch (error) {
    console.error('❌ Redis connection failed:', error.message);
    redis.disconnect();
    return false;
  }
}

// Run tests
async function runTests() {
  console.log('\n🔍 Testing Database Connections...\n');
  
  const postgresOk = await testPostgres();
  const redisOk = await testRedis();
  
  console.log('\n' + '='.repeat(50));
  if (postgresOk && redisOk) {
    console.log('✅ All connections successful! You\'re ready to build! 🚀');
  } else {
    console.log('❌ Some connections failed. Check your Docker containers.');
  }
  console.log('='.repeat(50) + '\n');
}

runTests();