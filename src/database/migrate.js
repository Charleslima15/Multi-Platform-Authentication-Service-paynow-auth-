// Load environment variables first so any downstream modules that read
// process.env (like the DB pool) receive the values as strings.
require('dotenv').config();

const fs = require('fs').promises;
const path = require('path');
const { pgPool } = require('../config/database');
const logger = require('../config/logger');

async function runMigrations() {
  try {
    logger.info('Starting database migrations...');

    const migrationFile = path.join(__dirname, 'migrations', '001_create_users_table.sql');
    const sql = await fs.readFile(migrationFile, 'utf8');

    await pgPool.query(sql);

    logger.info('✅ Database migrations completed successfully');
    process.exit(0);
  } catch (error) {
    logger.error('❌ Migration failed:', error);
    process.exit(1);
  }
}

runMigrations();