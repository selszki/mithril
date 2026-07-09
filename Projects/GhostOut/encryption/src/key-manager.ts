// ============================================
// Privacy Guardian - Key Manager
// Handles DEK lifecycle: create, rotate, retrieve
// ============================================

import cryptoService from './crypto-service';
import mysql from 'mysql2/promise';
import { v4 as uuidv4 } from 'uuid';

export interface KeyInfo {
  keyId: string;
  userId: number;
  keyType: 'DEK' | 'KEK' | 'MASTER';
  isActive: boolean;
  createdAt: Date;
  expiresAt: Date | null;
}

export interface KeyRotationResult {
  oldKeyId: string | null;
  newKeyId: string;
  recordsReEncrypted: number;
  duration: number;
  success: boolean;
  error?: string;
}

export class KeyManager {
  private db: mysql.Pool;

  constructor(dbPool: mysql.Pool) {
    this.db = dbPool;
  }

  /**
   * Create a new DEK for a user
   */
  async createDEK(userId: number): Promise<KeyInfo> {
    const keyId = `dek_${uuidv4().replace(/-/g, '')}`;
    
    // Generate random DEK
    const dek = cryptoService.generateDEK();
    
    // Encrypt DEK with master key
    const { encryptedDEK, iv, authTag } = cryptoService.encryptDEK(dek);
    
    // Store encrypted DEK
    await this.db.execute(
      `INSERT INTO encryption_keys (key_id, user_id, key_type, encrypted_dek, algorithm, key_version, is_active)
       VALUES (?, ?, 'DEK', ?, 'AES-256-GCM', 1, TRUE)`,
      [keyId, userId, JSON.stringify({ encryptedDEK, iv, authTag })]
    );

    return {
      keyId,
      userId,
      keyType: 'DEK',
      isActive: true,
      createdAt: new Date(),
      expiresAt: null
    };
  }

  /**
   * Get active DEK for a user
   */
  async getActiveDEK(userId: number): Promise<{ keyId: string; dek: Buffer } | null> {
    const [rows] = await this.db.execute<mysql.RowDataPacket[]>(
      `SELECT key_id, encrypted_dek FROM encryption_keys 
       WHERE user_id = ? AND key_type = 'DEK' AND is_active = TRUE 
       ORDER BY created_at DESC LIMIT 1`,
      [userId]
    );

    if (rows.length === 0) {
      return null;
    }

    const row = rows[0];
    const { encryptedDEK, iv, authTag } = JSON.parse(row.encrypted_dek);
    const dek = cryptoService.decryptDEK(encryptedDEK, iv, authTag);

    return { keyId: row.key_id, dek };
  }

  /**
   * Rotate DEK for a user (re-encrypt all data)
   */
  async rotateDEK(userId: number): Promise<KeyRotationResult> {
    const startTime = Date.now();
    
    try {
      // Get old DEK
      const oldDEKInfo = await this.getActiveDEK(userId);
      if (!oldDEKInfo) {
        throw new Error('No active DEK found');
      }

      // Create new DEK
      const newDEK = cryptoService.generateDEK();
      const newKeyId = `dek_${uuidv4().replace(/-/g, '')}`;
      const { encryptedDEK, iv, authTag } = cryptoService.encryptDEK(newDEK);

      // Deactivate old DEK
      await this.db.execute(
        `UPDATE encryption_keys SET is_active = FALSE WHERE key_id = ?`,
        [oldDEKInfo.keyId]
      );

      // Store new DEK
      await this.db.execute(
        `INSERT INTO encryption_keys (key_id, user_id, key_type, encrypted_dek, algorithm, key_version, is_active)
         VALUES (?, ?, 'DEK', ?, 'AES-256-GCM', ?, TRUE)`,
        [newKeyId, userId, JSON.stringify({ encryptedDEK, iv, authTag }), 
         await this.getNextVersion(userId) + 1]
      );

      // Re-encrypt user data
      const recordsReEncrypted = await this.reEncryptUserData(userId, oldDEKInfo.dek, newDEK);

      const duration = Date.now() - startTime;

      // Record rotation
      await this.db.execute(
        `INSERT INTO key_rotation_history (user_id, old_key_id, new_key_id, records_re_encrypted, rotation_duration_ms, status)
         VALUES (?, ?, ?, ?, ?, 'completed')`,
        [userId, oldDEKInfo.keyId, newKeyId, recordsReEncrypted, duration]
      );

      return {
        oldKeyId: oldDEKInfo.keyId,
        newKeyId,
        recordsReEncrypted,
        duration,
        success: true
      };
    } catch (error) {
      const duration = Date.now() - startTime;
      const errorMessage = error instanceof Error ? error.message : 'Unknown error';

      // Record failed rotation
      await this.db.execute(
        `INSERT INTO key_rotation_history (user_id, new_key_id, rotation_duration_ms, status, error_message)
         VALUES (?, ?, ?, 'failed', ?)`,
        [userId, `dek_failed_${Date.now()}`, duration, errorMessage]
      );

      return {
        oldKeyId: null,
        newKeyId: '',
        recordsReEncrypted: 0,
        duration,
        success: false,
        error: errorMessage
      };
    }
  }

  /**
   * Re-encrypt user data with new DEK
   */
  private async reEncryptUserData(
    userId: number, 
    oldDEK: Buffer, 
    newDEK: Buffer
  ): Promise<number> {
    // Get user's encrypted profile
    const [rows] = await this.db.execute<mysql.RowDataPacket[]>(
      `SELECT * FROM user_profiles WHERE user_id = ?`,
      [userId]
    );

    if (rows.length === 0) {
      return 0;
    }

    const profile = rows[0];
    let reEncryptedCount = 0;

    // Re-encrypt each encrypted field
    const encryptedFields = [
      'full_name_encrypted', 'email_encrypted', 'phone_encrypted',
      'current_address_encrypted', 'previous_addresses_encrypted', 
      'dob_encrypted', 'city_encrypted', 'state_encrypted', 'zip_encrypted'
    ];

    for (const field of encryptedFields) {
      if (profile[field]) {
        try {
          // Decrypt with old DEK
          const encryptedData = JSON.parse(profile[field]);
          const plaintext = cryptoService.decrypt(encryptedData, oldDEK);
          
          // Re-encrypt with new DEK
          const newEncrypted = cryptoService.encrypt(plaintext, newDEK);
          
          // Update database
          await this.db.execute(
            `UPDATE user_profiles SET ${field} = ?, encryption_key_id = ? WHERE user_id = ?`,
            [JSON.stringify(newEncrypted), await this.getActiveKeyId(userId), userId]
          );
          
          reEncryptedCount++;
        } catch (error) {
          console.error(`Failed to re-encrypt ${field}:`, error);
        }
      }
    }

    // Update encryption version
    await this.db.execute(
      `UPDATE user_profiles SET encryption_version = encryption_version + 1, last_encrypted_at = NOW() WHERE user_id = ?`,
      [userId]
    );

    return reEncryptedCount;
  }

  private async getNextVersion(userId: number): Promise<number> {
    const [rows] = await this.db.execute<mysql.RowDataPacket[]>(
      `SELECT MAX(key_version) as max_version FROM encryption_keys WHERE user_id = ? AND key_type = 'DEK'`,
      [userId]
    );
    return (rows[0]?.max_version || 0);
  }

  private async getActiveKeyId(userId: number): Promise<string> {
    const [rows] = await this.db.execute<mysql.RowDataPacket[]>(
      `SELECT key_id FROM encryption_keys WHERE user_id = ? AND is_active = TRUE ORDER BY created_at DESC LIMIT 1`,
      [userId]
    );
    return rows[0]?.key_id || null;
  }

  /**
   * Get key rotation history for a user
   */
  async getRotationHistory(userId: number, limit: number = 10): Promise<KeyRotationResult[]> {
    const [rows] = await this.db.execute<mysql.RowDataPacket[]>(
      `SELECT old_key_id, new_key_id, records_re_encrypted, rotation_duration_ms, status, error_message, created_at
       FROM key_rotation_history WHERE user_id = ? ORDER BY created_at DESC LIMIT ?`,
      [userId, limit]
    );

    return rows.map(row => ({
      oldKeyId: row.old_key_id,
      newKeyId: row.new_key_id,
      recordsReEncrypted: row.records_re_encrypted,
      duration: row.rotation_duration_ms,
      success: row.status === 'completed',
      error: row.error_message
    }));
  }

  /**
   * Verify key integrity
   */
  async verifyKeyIntegrity(userId: number): Promise<{ valid: boolean; errors: string[] }> {
    const errors: string[] = [];
    
    const activeDEK = await this.getActiveDEK(userId);
    if (!activeDEK) {
      errors.push('No active DEK found');
    }

    const [profileRows] = await this.db.execute<mysql.RowDataPacket[]>(
      `SELECT * FROM user_profiles WHERE user_id = ?`,
      [userId]
    );

    if (profileRows.length > 0) {
      const profile = profileRows[0];
      
      // Verify each encrypted field can be decrypted
      const encryptedFields = [
        'full_name_encrypted', 'email_encrypted', 'phone_encrypted',
        'current_address_encrypted', 'dob_encrypted'
      ];

      for (const field of encryptedFields) {
        if (profile[field]) {
          try {
            const encryptedData = JSON.parse(profile[field]);
            cryptoService.decrypt(encryptedData, activeDEK!.dek);
          } catch {
            errors.push(`Field ${field} failed decryption verification`);
          }
        }
      }
    }

    return {
      valid: errors.length === 0,
      errors
    };
  }
}

export default KeyManager;
