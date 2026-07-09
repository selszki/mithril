/**
 * Data Fingerprint Tracker
 * Detects and tracks sensitive data patterns
 */

import * as crypto from 'crypto';

export interface Fingerprint {
  type: FingerprintType;
  value: string;
  maskedValue: string;
  hash: string;
  isValid: boolean;
}

export type FingerprintType = 
  | 'ssn' 
  | 'credit_card' 
  | 'phone' 
  | 'email' 
  | 'dob' 
  | 'drivers_license' 
  | 'passport' 
  | 'bank_account';

export interface FingerprintMatch {
  fingerprint: Fingerprint;
  source: string;
  sourceDetails?: string;
  timestamp: Date;
  context?: string;
}

// Regex patterns for each fingerprint type
export const FINGERPRINT_PATTERNS: Record<FingerprintType, RegExp> = {
  ssn: /\b(\d{3}-\d{2}-\d{4})\b/g,
  credit_card: /\b(\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4})\b/g,
  phone: /\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b/g,
  email: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/g,
  dob: /\b(?:(?:0[1-9]|1[0-2])[\/\-](?:0[1-9]|[12]\d|3[01])[\/\-](?:19|20)\d{2}|(?:19|20)\d{2}[\/\-](?:0[1-9]|1[0-2])[\/\-](?:0[1-9]|[12]\d|3[01]))\b/g,
  drivers_license: /\b[A-Z]{1,2}\d{5,8}\b/g,
  passport: /\b[A-Z]{1,2}\d{6,9}\b/g,
  bank_account: /\b\d{8,17}\b/g,
};

// Masking functions for each type
export const MASKING_FUNCTIONS: Record<FingerprintType, (value: string) => string> = {
  ssn: (v) => `XXX-XX-${v.slice(-4)}`,
  credit_card: (v) => `XXXX-XXXX-XXXX-${v.replace(/[-\s]/g, '').slice(-4)}`,
  phone: (v) => `(${v.slice(0, 3)}) XXX-${v.slice(-4)}`,
  email: (v) => {
    const [local, domain] = v.split('@');
    return `${local.slice(0, 2)}***@${domain}`;
  },
  dob: (v) => `XX/XX/${v.slice(-4)}`,
  drivers_license: (v) => `X${'X'.repeat(v.length - 1)}`,
  passport: (v) => `X${'X'.repeat(v.length - 1)}`,
  bank_account: (v) => `****${v.slice(-4)}`,
};

export class FingerprintTracker {
  private trackedFingerprints: Map<string, Fingerprint> = new Map();
  private alertCallback?: (match: FingerprintMatch) => void;
  
  constructor(alertCallback?: (match: FingerprintMatch) => void) {
    this.alertCallback = alertCallback;
  }
  
  /**
   * Extract all fingerprints from text
   */
  extractAll(text: string): Fingerprint[] {
    const fingerprints: Fingerprint[] = [];
    
    for (const [type, pattern] of Object.entries(FINGERPRINT_PATTERNS)) {
      const matches = text.matchAll(pattern);
      for (const match of matches) {
        const value = match[1] || match[0];
        const fingerprint = this.createFingerprint(type as FingerprintType, value);
        if (fingerprint.isValid) {
          fingerprints.push(fingerprint);
        }
      }
    }
    
    return fingerprints;
  }
  
  /**
   * Create a fingerprint from a value
   */
  createFingerprint(type: FingerprintType, value: string): Fingerprint {
    const normalized = this.normalize(type, value);
    const maskedValue = MASKING_FUNCTIONS[type](value);
    const hash = this.hash(normalized);
    
    const isValid = this.validate(type, normalized);
    
    return {
      type,
      value: normalized,
      maskedValue,
      hash,
      isValid,
    };
  }
  
  /**
   * Normalize value based on type
   */
  normalize(type: FingerprintType, value: string): string {
    switch (type) {
      case 'ssn':
      case 'credit_card':
      case 'bank_account':
        return value.replace(/[-\s]/g, '');
      
      case 'phone':
        return value.replace(/[-\s.\(\)]/g, '').replace(/^\+?1/, '');
      
      case 'email':
        return value.toLowerCase().trim();
      
      case 'dob':
        // Normalize to YYYY-MM-DD
        const parts = value.match(/(\d+)[\/\-](\d+)[\/\-](\d+)/);
        if (parts) {
          const [, a, b, c] = parts;
          if (a.length === 4) return `${a}-${b.padStart(2, '0')}-${c.padStart(2, '0')}`;
          if (c.length === 4) return `${c}-${a.padStart(2, '0')}-${b.padStart(2, '0')}`;
        }
        return value;
      
      default:
        return value.toUpperCase().trim();
    }
  }
  
  /**
   * Hash a value for storage
   */
  hash(value: string): string {
    return crypto.createHash('sha256').update(value).digest('hex');
  }
  
  /**
   * Validate a fingerprint value
   */
  validate(type: FingerprintType, value: string): boolean {
    switch (type) {
      case 'ssn':
        return this.validateSSN(value);
      
      case 'credit_card':
        return this.validateLuhn(value) && this.validateCreditCardLength(value);
      
      case 'phone':
        return this.validatePhone(value);
      
      case 'email':
        return this.validateEmail(value);
      
      default:
        return true;
    }
  }
  
  /**
   * Validate SSN format
   */
  private validateSSN(value: string): boolean {
    // Basic SSN validation
    if (!/^\d{9}$/.test(value)) return false;
    
    // Invalid area numbers
    if (value.startsWith('000')) return false;
    if (value.startsWith('666')) return false;
    if (parseInt(value.slice(0, 3)) > 899) return false;
    
    // Invalid group numbers
    if (value.slice(3, 5) === '00') return false;
    
    // Invalid serial numbers
    if (value.slice(5) === '0000') return false;
    
    return true;
  }
  
  /**
   * Luhn algorithm for credit card validation
   */
  private validateLuhn(value: string): boolean {
    let sum = 0;
    let isEven = false;
    
    for (let i = value.length - 1; i >= 0; i--) {
      let digit = parseInt(value[i]);
      
      if (isEven) {
        digit *= 2;
        if (digit > 9) digit -= 9;
      }
      
      sum += digit;
      isEven = !isEven;
    }
    
    return sum % 10 === 0;
  }
  
  /**
   * Validate credit card length by type
   */
  private validateCreditCardLength(value: string): boolean {
    const len = value.replace(/[-\s]/g, '').length;
    return len >= 13 && len <= 19;
  }
  
  /**
   * Validate phone number
   */
  private validatePhone(value: string): boolean {
    const cleaned = value.replace(/\D/g, '');
    return cleaned.length === 10 || (cleaned.length === 11 && cleaned.startsWith('1'));
  }
  
  /**
   * Validate email format
   */
  private validateEmail(value: string): boolean {
    const [local, domain] = value.split('@');
    if (!local || !domain) return false;
    if (local.length > 64) return false;
    if (domain.length > 255) return false;
    return /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(value);
  }
  
  /**
   * Track a fingerprint
   */
  track(fingerprint: Fingerprint): void {
    const key = `${fingerprint.type}:${fingerprint.hash}`;
    this.trackedFingerprints.set(key, fingerprint);
  }
  
  /**
   * Check if text contains any tracked fingerprints
   */
  checkText(text: string): FingerprintMatch[] {
    const matches: FingerprintMatch[] = [];
    const extracted = this.extractAll(text);
    
    for (const fingerprint of extracted) {
      const key = `${fingerprint.type}:${fingerprint.hash}`;
      
      if (this.trackedFingerprints.has(key)) {
        const match: FingerprintMatch = {
          fingerprint,
          source: 'text_scan',
          timestamp: new Date(),
        };
        matches.push(match);
        
        // Trigger alert callback
        this.alertCallback?.(match);
      }
    }
    
    return matches;
  }
  
  /**
   * Scan for fingerprints in text and track new ones
   */
  scanAndTrack(text: string, source: string): Fingerprint[] {
    const extracted = this.extractAll(text);
    const newFingerprints: Fingerprint[] = [];
    
    for (const fingerprint of extracted) {
      const key = `${fingerprint.type}:${fingerprint.hash}`;
      
      if (!this.trackedFingerprints.has(key) && fingerprint.isValid) {
        this.track(fingerprint);
        newFingerprints.push(fingerprint);
      }
    }
    
    return newFingerprints;
  }
  
  /**
   * Get all tracked fingerprints
   */
  getTrackedFingerprints(): Fingerprint[] {
    return Array.from(this.trackedFingerprints.values());
  }
  
  /**
   * Export fingerprints as masked values (for storage)
   */
  exportMasked(): Array<{ type: FingerprintType; maskedValue: string }> {
    return this.getTrackedFingerprints().map(f => ({
      type: f.type,
      maskedValue: f.maskedValue,
    }));
  }
  
  /**
   * Load fingerprints from masked storage
   */
  loadFromMasked(fingerprints: Array<{ type: FingerprintType; maskedValue: string }>): void {
    // Note: We can only load masked values, not recover originals
    for (const f of fingerprints) {
      this.trackedFingerprints.set(`${f.type}:${this.hash(f.maskedValue)}`, {
        type: f.type,
        value: '',
        maskedValue: f.maskedValue,
        hash: this.hash(f.maskedValue),
        isValid: true,
      });
    }
  }
  
  /**
   * Clear all tracked fingerprints
   */
  clear(): void {
    this.trackedFingerprints.clear();
  }
}

export default FingerprintTracker;
