/**
 * Breach Monitor
 * Detects if user data has been exposed in known data breaches
 */

export interface Breach {
  name: string;
  title: string;
  domain: string;
  breachDate: string;
  addedDate: string;
  modifiedDate: string;
  pwnCount: number;
  description: string;
  logoPath: string;
  dataClasses: string[];
  isVerified: boolean;
  isFabricated: boolean;
  isSensitive: boolean;
  isRetired: boolean;
  isSpamList: boolean;
  isMalware: boolean;
  isSubscriptionFree: boolean;
}

export interface BreachedAccount {
  name: string;
  title: string;
  domain: string;
  breachDate: string;
  addedDate: string;
  modifiedDate: string;
  pwnCount: number;
  description: string;
  logoPath: string;
  dataClasses: string[];
  isVerified: boolean;
  isFabricated: boolean;
  isSensitive: boolean;
  isRetired: boolean;
  isSpamList: boolean;
  isMalware: boolean;
  isSubscriptionFree: boolean;
}

export interface Paste {
  Id: string;
  Source: string;
  Title: string;
  Date: string;
  EmailCount: number;
}

export interface BreachCheckResult {
  email: string;
  breaches: Breach[];
  pastes: Paste[];
  checkedAt: Date;
  totalBreaches: number;
  totalPastes: number;
  riskLevel: 'low' | 'medium' | 'high' | 'critical';
  exposedDataClasses: string[];
}

export interface MonitoredEmail {
  id: number;
  email: string;
  userId: number;
  checkInterval: 'daily' | 'weekly' | 'monthly';
  lastChecked: Date | null;
  alertOnBreach: boolean;
  alertOnPaste: boolean;
  isActive: boolean;
  createdAt: Date;
}

export interface Alert {
  id: number;
  userId: number;
  email: string;
  breachName: string;
  breachDate: string;
  dataExposed: string[];
  severity: 'low' | 'medium' | 'high' | 'critical';
  isRead: boolean;
  isResolved: boolean;
  resolvedAt: Date | null;
  createdAt: Date;
}

export class BreachMonitor {
  private apiKey: string;
  private baseUrl: string = 'https://haveibeenpwned.com/api/v3';
  private userAgent: string = 'PrivacyGuardian-App';
  private cache: Map<string, { data: BreachCheckResult; expiry: Date }> = new Map();
  private cacheTtlMs: number = 60 * 60 * 1000; // 1 hour
  
  constructor(apiKey?: string) {
    this.apiKey = apiKey || process.env.HIBP_API_KEY || '';
  }
  
  /**
   * Check if HIBP API is configured
   */
  isConfigured(): boolean {
    return this.apiKey.length > 0;
  }
  
  /**
   * Check a single email for breaches
   */
  async checkEmail(email: string, forceRefresh: boolean = false): Promise<BreachCheckResult | null> {
    // Check cache first
    if (!forceRefresh && this.cache.has(email)) {
      const cached = this.cache.get(email)!;
      if (cached.expiry > new Date()) {
        return cached.data;
      }
    }
    
    // Check HIBP API
    if (!this.isConfigured()) {
      console.warn('HIBP API key not configured. Using mock data for demo.');
      return this.getMockBreachResult(email);
    }
    
    try {
      const breaches = await this.getBreaches(email);
      const pastes = await this.getPastes(email);
      
      const result: BreachCheckResult = {
        email,
        breaches,
        pastes,
        checkedAt: new Date(),
        totalBreaches: breaches.length,
        totalPastes: pastes.length,
        riskLevel: this.calculateRiskLevel(breaches, pastes),
        exposedDataClasses: [...new Set(breaches.flatMap(b => b.dataClasses))],
      };
      
      // Cache the result
      this.cache.set(email, {
        data: result,
        expiry: new Date(Date.now() + this.cacheTtlMs),
      });
      
      return result;
    } catch (error) {
      console.error(`Error checking breaches for ${email}:`, error);
      return null;
    }
  }
  
  /**
   * Get all breaches for an email
   */
  private async getBreaches(email: string): Promise<Breach[]> {
    const url = `${this.baseUrl}/breachedaccount/${encodeURIComponent(email)}?truncateResponse=false`;
    
    const response = await fetch(url, {
      headers: {
        'hibp-api-key': this.apiKey,
        'user-agent': this.userAgent,
      },
    });
    
    if (response.status === 200) {
      return await response.json();
    } else if (response.status === 404) {
      return []; // No breaches found
    } else if (response.status === 429) {
      throw new Error('Rate limited. Wait before making more requests.');
    } else {
      throw new Error(`API error: ${response.status}`);
    }
  }
  
  /**
   * Get all pastes for an email
   */
  private async getPastes(email: string): Promise<Paste[]> {
    const url = `${this.baseUrl}/pasteaccount/${encodeURIComponent(email)}`;
    
    const response = await fetch(url, {
      headers: {
        'hibp-api-key': this.apiKey,
        'user-agent': this.userAgent,
      },
    });
    
    if (response.status === 200) {
      return await response.json();
    } else if (response.status === 404) {
      return []; // No pastes found
    } else {
      throw new Error(`API error: ${response.status}`);
    }
  }
  
  /**
   * Get all known breaches (without checking specific email)
   */
  async getAllBreaches(): Promise<Breach[]> {
    const url = `${this.baseUrl}/breaches`;
    
    const response = await fetch(url, {
      headers: {
        'hibp-api-key': this.apiKey,
        'user-agent': this.userAgent,
      },
    });
    
    if (response.status === 200) {
      return await response.json();
    } else {
      throw new Error(`API error: ${response.status}`);
    }
  }
  
  /**
   * Get breaches by domain
   */
  async getBreachesByDomain(domain: string): Promise<Breach[]> {
    const url = `${this.baseUrl}/breaches?domain=${encodeURIComponent(domain)}`;
    
    const response = await fetch(url, {
      headers: {
        'hibp-api-key': this.apiKey,
        'user-agent': this.userAgent,
      },
    });
    
    if (response.status === 200) {
      return await response.json();
    } else {
      throw new Error(`API error: ${response.status}`);
    }
  }
  
  /**
   * Calculate risk level based on breaches and pastes
   */
  private calculateRiskLevel(breaches: Breach[], pastes: Paste[]): 'low' | 'medium' | 'high' | 'critical' {
    const breachCount = breaches.length;
    const pasteCount = pastes.length;
    
    // Check for high-risk data classes
    const highRiskClasses = ['Passwords', 'Credit cards', 'Bank account numbers', 'Social security numbers', 'National ID numbers'];
    const hasHighRisk = breaches.some(b => 
      b.dataClasses.some((c: string) => highRiskClasses.includes(c))
    );
    
    // Check for unverified/fabricated breaches
    const hasUnverified = breaches.some(b => !b.isVerified || b.isFabricated);
    
    // Calculate score
    let score = 0;
    score += breachCount * 10;
    score += pasteCount * 5;
    if (hasHighRisk) score += 40;
    if (hasUnverified) score -= 10;
    
    if (score >= 70) return 'critical';
    if (score >= 40) return 'high';
    if (score >= 15) return 'medium';
    return 'low';
  }
  
  /**
   * Generate mock breach result for demo/testing
   */
  private getMockBreachResult(email: string): BreachCheckResult {
    // Simulate different breach scenarios based on email domain
    const domain = email.split('@')[1] || '';
    const mockBreaches: Breach[] = domain.includes('test') ? [] : [
      {
        name: 'Adobe',
        title: 'Adobe',
        domain: 'adobe.com',
        breachDate: '2013-10-04',
        addedDate: '2013-12-04',
        modifiedDate: '2022-05-15',
        pwnCount: 152445165,
        description: 'In October 2013, 153 million Adobe accounts were breached with each containing an internal ID, username, email, encrypted password and a password hint in plain text.',
        logoPath: '',
        dataClasses: ['Email addresses', 'Password hints', 'Passwords', 'Usernames'],
        isVerified: true,
        isFabricated: false,
        isSensitive: false,
        isRetired: false,
        isSpamList: false,
        isMalware: false,
        isSubscriptionFree: false,
      },
    ];
    
    const mockPastes: Paste[] = domain.includes('test') ? [] : [
      {
        Id: 'test-paste-1',
        Source: 'Pastebin',
        Title: 'Email List',
        Date: '2024-01-15',
        EmailCount: 10000,
      },
    ];
    
    return {
      email,
      breaches: mockBreaches,
      pastes: mockPastes,
      checkedAt: new Date(),
      totalBreaches: mockBreaches.length,
      totalPastes: mockPastes.length,
      riskLevel: this.calculateRiskLevel(mockBreaches, mockPastes),
      exposedDataClasses: [...new Set(mockBreaches.flatMap(b => b.dataClasses))],
    };
  }
  
  /**
   * Check multiple emails in batch
   */
  async checkEmails(emails: string[], delayMs: number = 1500): Promise<Map<string, BreachCheckResult>> {
    const results = new Map<string, BreachCheckResult>();
    
    for (const email of emails) {
      const result = await this.checkEmail(email);
      if (result) {
        results.set(email, result);
      }
      
      // Rate limiting - HIBP allows 1 request per 1500ms with free tier
      if (emails.indexOf(email) < emails.length - 1) {
        await this.sleep(delayMs);
      }
    }
    
    return results;
  }
  
  /**
   * Monitor an email for continuous breach checking
   */
  async monitorEmail(
    email: string,
    checkIntervalMs: number = 24 * 60 * 60 * 1000 // Daily
  ): Promise<void> {
    // Initial check
    const result = await this.checkEmail(email);
    
    if (result && result.breaches.length > 0) {
      console.log(`[!] ${email} found in ${result.breaches.length} breach(es)`);
      // TODO: Send alert via notification system
    }
    
    // Schedule next check
    setTimeout(() => this.monitorEmail(email, checkIntervalMs), checkIntervalMs);
  }
  
  /**
   * Get breach statistics
   */
  async getStats(): Promise<{
    totalBreaches: number;
    totalAccounts: number;
    latestBreach: Breach | null;
  }> {
    const breaches = await this.getAllBreaches();
    
    const totalAccounts = breaches.reduce((sum, b) => sum + b.pwnCount, 0);
    const sorted = [...breaches].sort((a, b) => 
      new Date(b.breachDate).getTime() - new Date(a.breachDate).getTime()
    );
    
    return {
      totalBreaches: breaches.length,
      totalAccounts,
      latestBreach: sorted[0] || null,
    };
  }
  
  /**
   * Clear cache
   */
  clearCache(): void {
    this.cache.clear();
  }
  
  /**
   * Helper: sleep
   */
  private sleep(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms));
  }
}

export default BreachMonitor;
