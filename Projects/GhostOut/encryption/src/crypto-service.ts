// ============================================
// Privacy Guardian - Encryption Service
// AES-256-GCM Envelope Encryption Implementation
// ============================================

import * as crypto from 'crypto';

const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 16;
const AUTH_TAG_LENGTH = 16;
const SALT_LENGTH = 32;
const KEY_LENGTH = 32;
const PBKDF2_ITERATIONS = 100000;

export interface EncryptedData {
  ciphertext: string;      // Base64 encoded encrypted data
  iv: string;              // Base64 encoded initialization vector
  authTag: string;         // Base64 encoded authentication tag
  salt: string;            // Base64 encoded salt (for key derivation)
  version: number;         // Encryption version for key rotation
}

export interface KeyPair {
  kek: Buffer;             // Key Encryption Key (derived from password)
  dek: Buffer;             // Data Encryption Key (randomly generated)
}

export class CryptoService {
  private masterKey: Buffer | null = null;
  private keyDerivationSalt: Buffer;

  constructor(masterKeyHex?: string) {
    // Use provided master key or derive from environment
    if (masterKeyHex) {
      this.masterKey = Buffer.from(masterKeyHex, 'hex');
      if (this.masterKey.length !== KEY_LENGTH) {
        throw new Error(`Master key must be ${KEY_LENGTH} bytes (${KEY_LENGTH * 2} hex characters)`);
      }
    }
    // Salt for key derivation - in production, this should be stored securely
    this.keyDerivationSalt = crypto.randomBytes(SALT_LENGTH);
  }

  /**
   * Generate a cryptographically secure random DEK
   */
  generateDEK(): Buffer {
    return crypto.randomBytes(KEY_LENGTH);
  }

  /**
   * Derive a KEK from a password using PBKDF2
   */
  deriveKEKFromPassword(password: string, salt?: Buffer): { kek: Buffer; salt: Buffer } {
    const useSalt = salt || crypto.randomBytes(SALT_LENGTH);
    const kek = crypto.pbkdf2Sync(
      password,
      useSalt,
      PBKDF2_ITERATIONS,
      KEY_LENGTH,
      'sha512'
    );
    return { kek, salt: useSalt };
  }

  /**
   * Encrypt data using AES-256-GCM (authenticated encryption)
   */
  encrypt(plaintext: string, key: Buffer): EncryptedData {
    if (!plaintext) {
      throw new Error('Plaintext cannot be empty');
    }

    // Generate random IV for each encryption
    const iv = crypto.randomBytes(IV_LENGTH);
    
    // Create cipher
    const cipher = crypto.createCipheriv(ALGORITHM, key, iv, {
      authTagLength: AUTH_TAG_LENGTH
    });

    // Encrypt the plaintext
    let ciphertext = cipher.update(plaintext, 'utf8', 'base64');
    ciphertext += cipher.final('base64');

    // Get the authentication tag
    const authTag = cipher.getAuthTag();

    return {
      ciphertext,
      iv: iv.toString('base64'),
      authTag: authTag.toString('base64'),
      salt: this.keyDerivationSalt.toString('base64'),
      version: 1
    };
  }

  /**
   * Decrypt data using AES-256-GCM
   */
  decrypt(encryptedData: EncryptedData, key: Buffer): string {
    const { ciphertext, iv, authTag } = encryptedData;

    // Create decipher
    const decipher = crypto.createDecipheriv(
      ALGORITHM,
      key,
      Buffer.from(iv, 'base64'),
      { authTagLength: AUTH_TAG_LENGTH }
    );

    // Set the authentication tag
    decipher.setAuthTag(Buffer.from(authTag, 'base64'));

    // Decrypt
    let plaintext = decipher.update(ciphertext, 'base64', 'utf8');
    plaintext += decipher.final('utf8');

    return plaintext;
  }

  /**
   * Encrypt a DEK with the master key (envelope encryption)
   */
  encryptDEK(dek: Buffer): { encryptedDEK: string; iv: string; authTag: string } {
    if (!this.masterKey) {
      throw new Error('Master key not configured');
    }

    const iv = crypto.randomBytes(IV_LENGTH);
    const cipher = crypto.createCipheriv(ALGORITHM, this.masterKey, iv, {
      authTagLength: AUTH_TAG_LENGTH
    });

    let encrypted = cipher.update(dek.toString('hex'), 'hex', 'base64');
    encrypted += cipher.final('base64');
    const authTag = cipher.getAuthTag();

    return {
      encryptedDEK: encrypted,
      iv: iv.toString('base64'),
      authTag: authTag.toString('base64')
    };
  }

  /**
   * Decrypt a DEK with the master key
   */
  decryptDEK(encryptedDEK: string, iv: string, authTag: string): Buffer {
    if (!this.masterKey) {
      throw new Error('Master key not configured');
    }

    const decipher = crypto.createDecipheriv(
      ALGORITHM,
      this.masterKey,
      Buffer.from(iv, 'base64'),
      { authTagLength: AUTH_TAG_LENGTH }
    );

    decipher.setAuthTag(Buffer.from(authTag, 'base64'));

    let decrypted = decipher.update(encryptedDEK, 'base64', 'hex');
    decrypted += decipher.final('hex');

    return Buffer.from(decrypted, 'hex');
  }

  /**
   * Hash sensitive data for searching (one-way, not reversible)
   * Uses SHA-256 with a salt
   */
  hashForSearch(plaintext: string, salt?: string): string {
    const useSalt = salt || this.keyDerivationSalt.toString('base64');
    return crypto
      .createHash('sha256')
      .update(plaintext + useSalt)
      .digest('hex');
  }

  /**
   * Generate a secure HMAC for data integrity
   */
  generateHMAC(data: string, key: Buffer): string {
    return crypto
      .createHmac('sha512', key)
      .update(data)
      .digest('base64');
  }

  /**
   * Verify HMAC
   */
  verifyHMAC(data: string, hmac: string, key: Buffer): boolean {
    const expectedHMAC = this.generateHMAC(data, key);
    return crypto.timingSafeEqual(
      Buffer.from(hmac, 'base64'),
      Buffer.from(expectedHMAC, 'base64')
    );
  }

  /**
   * Generate a secure random token
   */
  generateToken(length: number = 32): string {
    return crypto.randomBytes(length).toString('base64url');
  }

  /**
   * Encrypt object fields (for批量 encryption)
   */
  encryptFields<T extends Record<string, any>>(
    obj: T,
    fields: (keyof T)[],
    key: Buffer
  ): { encrypted: Partial<T>; hashes: Partial<Record<keyof T, string>> } {
    const encrypted: Partial<T> = {};
    const hashes: Partial<Record<keyof T, string>> = {};

    for (const field of fields) {
      const value = obj[field];
      if (value !== null && value !== undefined) {
        const valueStr = String(value);
        const encryptedData = this.encrypt(valueStr, key);
        (encrypted as any)[field] = JSON.stringify(encryptedData);
        hashes[field] = this.hashForSearch(valueStr);
      }
    }

    return { encrypted, hashes };
  }

  /**
   * Decrypt object fields
   */
  decryptFields<T extends Record<string, any>>(
    encryptedObj: Partial<T>,
    fields: (keyof T)[],
    key: Buffer
  ): Partial<T> {
    const decrypted: Partial<T> = {};

    for (const field of fields) {
      const encryptedValue = encryptedObj[field];
      if (encryptedValue !== null && encryptedValue !== undefined) {
        try {
          const encryptedData: EncryptedData = JSON.parse(String(encryptedValue));
          (decrypted as any)[field] = this.decrypt(encryptedData, key);
        } catch (error) {
          console.error(`Failed to decrypt field ${String(field)}:`, error);
          (decrypted as any)[field] = null;
        }
      }
    }

    return decrypted;
  }
}

// Export singleton instance
export const cryptoService = new CryptoService(
  process.env.ENCRYPTION_MASTER_KEY || undefined
);

export default cryptoService;
