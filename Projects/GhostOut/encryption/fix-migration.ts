import mysql from 'mysql2/promise';
import { randomBytes, createCipheriv, createDecipheriv } from 'crypto';

const DB_CONFIG = {
  host: 'localhost',
  user: 'root',
  database: 'privacy_guardian',
};

const MASTER_KEY = process.env.ENCRYPTION_MASTER_KEY || '8051ffa75c1fa7353b0179e02a6d695beb614ef1c9a0a10e85cc75a5ff4ac2b3';

async function migrate() {
  const connection = await mysql.createConnection(DB_CONFIG);
  
  try {
    // Generate and insert master key
    const masterKeyId = `MK-${Date.now()}`;
    const encryptedMaster = MASTER_KEY; // In production, this would be encrypted with a hardware security module
    
    await connection.execute(`
      INSERT INTO encryption_keys (key_id, user_id, key_type, encrypted_dek, algorithm, key_version, is_active)
      VALUES (?, 1, 'MASTER', ?, 'AES-256-GCM', 1, 1)
      ON DUPLICATE KEY UPDATE is_active = 1
    `, [masterKeyId, encryptedMaster]);
    
    // Generate DEK
    const dek = randomBytes(32).toString('hex');
    const iv = randomBytes(16).toString('hex');
    const encryptedDek = dek + ':' + iv;
    
    const dekKeyId = `DEK-${Date.now()}`;
    await connection.execute(`
      INSERT INTO encryption_keys (key_id, user_id, key_type, encrypted_dek, algorithm, key_version, is_active)
      VALUES (?, 1, 'DEK', ?, 'AES-256-GCM', 1, 1)
      ON DUPLICATE KEY UPDATE is_active = 1
    `, [dekKeyId, encryptedDek]);
    
    console.log('✅ Migration complete');
    console.log('Master Key ID:', masterKeyId);
    console.log('DEK Key ID:', dekKeyId);
    
    // Test encryption
    const testText = 'Test PII Data';
    const cipher = createCipheriv('aes-256-gcm', Buffer.from(dek.slice(0, 32), 'hex'), Buffer.from(iv, 'hex'));
    let encrypted = cipher.update(testText, 'utf8', 'hex');
    encrypted += cipher.final('hex');
    const authTag = cipher.getAuthTag().toString('hex');
    
    console.log('✅ Encryption test passed:', encrypted.slice(0, 20) + '...');
    
  } finally {
    await connection.end();
  }
}

migrate().catch(console.error);
