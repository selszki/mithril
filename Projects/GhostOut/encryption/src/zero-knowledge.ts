// ============================================
// Privacy Guardian - Zero-Knowledge Client
// Client-side encryption module for sensitive data
// ============================================

/**
 * Zero-Knowledge Architecture:
 * 
 * 1. User's master password NEVER leaves the client
 * 2. KEK is derived from password using PBKDF2 (client-side)
 * 3. DEK is generated client-side and sent to server already encrypted
 * 4. Server NEVER sees plaintext PII or encryption keys
 * 
 * Flow:
 * - Registration: password -> KEK -> generate DEK -> encrypt DEK with KEK -> send encrypted DEK to server
 * - Login: password -> KEK -> decrypt DEK (received from server) -> use DEK for operations
 * - All PII operations: encrypt/decrypt client-side ONLY
 */

import * as crypto from 'crypto';

const PBKDF2_ITERATIONS = 100000;
const KEY_LENGTH = 32;
const SALT_LENGTH = 32;

export interface ZKKeyPair {
  kek: Buffer;      // Key Encryption Key (derived from password)
  dek: Buffer;      // Data Encryption Key (random, encrypted with KEK)
  encryptedDEK: {
    ciphertext: string;
    iv: string;
    authTag: string;
  };
}

export interface EncryptedField {
  ciphertext: string;
  iv: string;
  authTag: string;
  version: number;
}

export interface UserRegistration {
  email: string;
  encryptedDEK: string;      // JSON stringified encrypted DEK
  dekSalt: string;           // Salt used for KEK derivation
  passwordVerifier: string;   // Hash of password for server-side auth (NOT the password itself)
}

/**
 * ZeroKnowledgeClient - Client-side encryption module
 */
export class ZeroKnowledgeClient {
  private kek: Buffer | null = null;
  private dek: Buffer | null = null;
  private salt: Buffer | null = null;

  /**
   * Derive KEK from password (client-side only)
   */
  deriveKEKFromPassword(password: string, salt?: Buffer): Buffer {
    this.salt = salt || crypto.randomBytes(SALT_LENGTH);
    this.kek = crypto.pbkdf2Sync(
      password,
      this.salt,
      PBKDF2_ITERATIONS,
      KEY_LENGTH,
      'sha512'
    );
    return this.kek;
  }

  /**
   * Generate a new DEK
   */
  generateDEK(): Buffer {
    if (!this.kek) {
      throw new Error('KEK not derived. Call deriveKEKFromPassword first.');
    }
    
    // Generate random DEK
    this.dek = crypto.randomBytes(KEY_LENGTH);
    return this.dek;
  }

  /**
   * Encrypt DEK with KEK (for sending to server)
   */
  encryptDEK(): { encryptedDEK: string; iv: string; authTag: string } {
    if (!this.kek || !this.dek) {
      throw new Error('KEK and DEK not initialized');
    }

    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.kek, iv, {
      authTagLength: 16
    });

    let encrypted = cipher.update(this.dek.toString('hex'), 'hex', 'base64');
    encrypted += cipher.final('base64');
    const authTag = cipher.getAuthTag();

    return {
      encryptedDEK: encrypted,
      iv: iv.toString('base64'),
      authTag: authTag.toString('base64')
    };
  }

  /**
   * Decrypt DEK received from server
   */
  decryptDEK(encryptedDEK: { encryptedDEK: string; iv: string; authTag: string }): Buffer {
    if (!this.kek) {
      throw new Error('KEK not derived. Call deriveKEKFromPassword first.');
    }

    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      this.kek,
      Buffer.from(encryptedDEK.iv, 'base64'),
      { authTagLength: 16 }
    );

    decipher.setAuthTag(Buffer.from(encryptedDEK.authTag, 'base64'));

    let decrypted = decipher.update(encryptedDEK.encryptedDEK, 'base64', 'hex');
    decrypted += decipher.final('hex');

    this.dek = Buffer.from(decrypted, 'hex');
    return this.dek;
  }

  /**
   * Encrypt a field with DEK
   */
  encryptField(plaintext: string): EncryptedField {
    if (!this.dek) {
      throw new Error('DEK not initialized. Call generateDEK or decryptDEK first.');
    }

    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.dek, iv, {
      authTagLength: 16
    });

    let ciphertext = cipher.update(plaintext, 'utf8', 'base64');
    ciphertext += cipher.final('base64');
    const authTag = cipher.getAuthTag();

    return {
      ciphertext,
      iv: iv.toString('base64'),
      authTag: authTag.toString('base64'),
      version: 1
    };
  }

  /**
   * Decrypt a field with DEK
   */
  decryptField(encryptedField: EncryptedField): string {
    if (!this.dek) {
      throw new Error('DEK not initialized');
    }

    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      this.dek,
      Buffer.from(encryptedField.iv, 'base64'),
      { authTagLength: 16 }
    );

    decipher.setAuthTag(Buffer.from(encryptedField.authTag, 'base64'));

    let plaintext = decipher.update(encryptedField.ciphertext, 'base64', 'utf8');
    plaintext += decipher.final('utf8');

    return plaintext;
  }

  /**
   * Encrypt multiple fields at once
   */
  encryptFields(plaintextFields: Record<string, string>): Record<string, EncryptedField> {
    const encrypted: Record<string, EncryptedField> = {};
    
    for (const [key, value] of Object.entries(plaintextFields)) {
      if (value !== null && value !== undefined && value !== '') {
        encrypted[key] = this.encryptField(value);
      }
    }
    
    return encrypted;
  }

  /**
   * Decrypt multiple fields at once
   */
  decryptFields(encryptedFields: Record<string, EncryptedField>): Record<string, string> {
    const decrypted: Record<string, string> = {};
    
    for (const [key, encrypted] of Object.entries(encryptedFields)) {
      try {
        decrypted[key] = this.decryptField(encrypted);
      } catch (error) {
        console.error(`Failed to decrypt field ${key}:`, error);
        decrypted[key] = '';
      }
    }
    
    return decrypted;
  }

  /**
   * Generate password verifier for server-side auth
   * Uses a different salt than KEK derivation
   */
  static generatePasswordVerifier(password: string): { verifier: string; salt: string } {
    const salt = crypto.randomBytes(SALT_LENGTH);
    const hash = crypto.pbkdf2Sync(
      password,
      salt,
      PBKDF2_ITERATIONS,
      KEY_LENGTH,
      'sha512'
    );
    
    return {
      verifier: hash.toString('base64'),
      salt: salt.toString('base64')
    };
  }

  /**
   * Verify password against stored verifier
   */
  static verifyPassword(password: string, storedVerifier: string, storedSalt: string): boolean {
    const hash = crypto.pbkdf2Sync(
      password,
      Buffer.from(storedSalt, 'base64'),
      PBKDF2_ITERATIONS,
      KEY_LENGTH,
      'sha512'
    );
    
    return crypto.timingSafeEqual(
      hash,
      Buffer.from(storedVerifier, 'base64')
    );
  }

  /**
   * Clear all keys from memory (for logout)
   */
  clearKeys(): void {
    if (this.kek) {
      crypto.randomFillSync(this.kek);
      this.kek = null;
    }
    if (this.dek) {
      crypto.randomFillSync(this.dek);
      this.dek = null;
    }
    this.salt = null;
  }

  /**
   * Get salt (for storing with user data)
   */
  getSalt(): string {
    if (!this.salt) {
      throw new Error('Salt not initialized');
    }
    return this.salt.toString('base64');
  }

  /**
   * Check if client is ready for encryption/decryption
   */
  isReady(): boolean {
    return this.kek !== null && this.dek !== null;
  }
}

// Export singleton for use throughout the app
export const zkClient = new ZeroKnowledgeClient();

export default ZeroKnowledgeClient;
