#!/usr/bin/env bun
/**
 * Migration Script: Encrypt Existing User Data
 * Run this ONCE to encrypt all existing PII in the database
 */

// Load environment
import { config } from 'dotenv';
config({ path: '../.env' });

import cryptoService from '../src/crypto-service';
import KeyManager from '../src/key-manager';
import mysql from 'mysql2/promise';

const dbConfig = {
  host: process.env.MYSQL_HOST || 'localhost',
  port: parseInt(process.env.MYSQL_PORT || '3306'),
  user: process.env.MYSQL_USER || 'pg_user',
  password: process.env.MYSQL_PASSWORD,
  database: process.env.MYSQL_DATABASE || 'privacy_guardian'
};

interface User {
  id: number;
  email: string;
  full_name: string | null;
  phone: string | null;
  current_address: string | null;
  previous_addresses: string | null;
  dob: string | null;
  city: string | null;
  state: string | null;
  zip: string | null;
}

async function migrateUserData() {
  console.log('🔐 Privacy Guardian - Data Encryption Migration');
  console.log('==============================================\n');

  const startTime = Date.now();
  let totalUsers = 0;
  let totalFieldsEncrypted = 0;
  let errors = 0;

  try {
    // Connect to database
    console.log('📡 Connecting to database...');
    const connection = await mysql.createConnection(dbConfig);
    const pool = mysql.createPool(dbConfig);
    console.log('✅ Connected\n');

    // Get all active users with profile data
    console.log('👤 Fetching users...');
    const [users] = await connection.query<mysql.RowDataPacket[]>(
      `SELECT id, email, full_name, phone, current_address, 
              previous_addresses, dob, city, state, zip
       FROM users WHERE is_active = TRUE`
    );
    totalUsers = users.length;
    console.log(`Found ${totalUsers} users to process\n`);

    // Initialize key manager
    const keyManager = new KeyManager(pool);

    // Process each user
    for (const user of users as User[]) {
      console.log(`\n👤 Processing user ${user.id} (${user.email})...`);

      try {
        // Check if profile already has encrypted fields
        const [existingProfile] = await connection.query<mysql.RowDataPacket[]>(
          `SELECT encryption_key_id FROM user_profiles WHERE user_id = ?`,
          [user.id]
        );

        // Create DEK for user if doesn't exist
        let dekInfo = await keyManager.getActiveDEK(user.id);
        if (!dekInfo) {
          console.log(`   🔑 Creating new DEK...`);
          const newKey = await keyManager.createDEK(user.id);
          dekInfo = await keyManager.getActiveDEK(user.id);
          console.log(`   ✅ DEK created: ${newKey.keyId}`);
        } else {
          console.log(`   🔑 Using existing DEK: ${dekInfo.keyId}`);
        }

        const dek = dekInfo!.dek;

        // Prepare fields to encrypt
        const fields = {
          full_name: user.full_name,
          phone: user.phone,
          current_address: user.current_address,
          previous_addresses: user.previous_addresses,
          dob: user.dob,
          city: user.city,
          state: user.state,
          zip: user.zip
        };

        const encryptedFields: Record<string, string> = {};
        const hashFields: Record<string, string> = {};

        // Encrypt each non-null field
        let fieldCount = 0;
        for (const [field, value] of Object.entries(fields)) {
          if (value !== null && value !== undefined && value !== '') {
            const encrypted = cryptoService.encrypt(String(value), dek);
            encryptedFields[`${field}_encrypted`] = JSON.stringify(encrypted);
            hashFields[`${field}_hash`] = cryptoService.hashForSearch(String(value));
            totalFieldsEncrypted++;
            fieldCount++;
          }
        }

        // Insert into user_profiles
        if (fieldCount > 0) {
          const columns = ['user_id', 'encryption_key_id', 'has_pii', 'pii_last_verified_at', ...Object.keys(encryptedFields), ...Object.keys(hashFields)];
          const placeholders = columns.map(() => '?').join(', ');
          
          const values = [
            user.id,
            dekInfo.keyId,
            true,
            new Date(),
            ...Object.values(encryptedFields),
            ...Object.values(hashFields)
          ];

          await connection.query(
            `INSERT INTO user_profiles (${columns.join(', ')}) VALUES (${placeholders})
             ON DUPLICATE KEY UPDATE 
               encryption_key_id = VALUES(encryption_key_id),
               has_pii = TRUE,
               pii_last_verified_at = NOW()`,
            values
          );

          console.log(`   ✅ Encrypted ${fieldCount} fields`);
        } else {
          console.log(`   ⏭️ No fields to encrypt`);
        }

      } catch (error) {
        console.error(`   ❌ Error processing user ${user.id}:`, error);
        errors++;
      }
    }

    // Summary
    const duration = Date.now() - startTime;

    console.log('\n\n==============================================');
    console.log('📊 MIGRATION SUMMARY');
    console.log('==============================================');
    console.log(`   Users processed:    ${totalUsers}`);
    console.log(`   Fields encrypted:    ${totalFieldsEncrypted}`);
    console.log(`   Errors:             ${errors}`);
    console.log(`   Duration:           ${(duration / 1000).toFixed(2)}s`);
    console.log('==============================================\n');

    if (errors === 0) {
      console.log('✅ Migration completed successfully!');
      console.log('\n📝 Next Steps:');
      console.log('   1. Verify encryption with: bun run verify');
      console.log('   2. Clear plaintext columns (after verification): bun run clear-plaintext');
    } else {
      console.log('⚠️ Migration completed with errors. Review above.');
    }

    await connection.end();
    await pool.end();

  } catch (error) {
    console.error('\n❌ Migration failed:', error);
    process.exit(1);
  }
}

// Run if called directly
migrateUserData();
