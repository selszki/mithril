/**
 * People Search Scanner
 * Scans people-search websites to find personal data
 */

import { Browser, chromium } from 'playwright';
import { ResultParser } from '../parsers/result-parser';
import { v4 as uuidv4 } from 'uuid';

export interface SearchQuery {
  firstName: string;
  lastName: string;
  middleName?: string;
  city?: string;
  state?: string;
  zip?: string;
  phone?: string;
  email?: string;
  age?: number;
}

export interface ExtractedData {
  fullName?: string;
  firstName?: string;
  lastName?: string;
  middleName?: string;
  maidenName?: string;
  aliases?: string[];
  
  currentAddress?: {
    street?: string;
    city?: string;
    state?: string;
    zip?: string;
  };
  previousAddresses?: Array<{
    street?: string;
    city?: string;
    state?: string;
    zip?: string;
    date?: string;
  }>;
  
  phoneNumbers?: string[];
  emailAddresses?: string[];
  
  dateOfBirth?: string;
  age?: number;
  birthYear?: number;
  
  relatives?: Array<{
    name: string;
    relationship?: string;
  }>;
  associates?: string[];
  socialProfiles?: string[];
  
  occupation?: string;
  education?: string;
  possibleDatesOfBirth?: string[];
}

export interface ScanResult {
  id: string;
  query: SearchQuery;
  site: string;
  siteUrl: string;
  found: boolean;
  confidence: number; // 0-1
  data: ExtractedData;
  screenshotPath?: string;
  timestamp: Date;
  errorMessage?: string;
  responseTimeMs: number;
}

export interface SiteConfig {
  name: string;
  domain: string;
  baseUrl: string;
  searchPath: string;
  method: 'GET' | 'POST';
  searchParamName: string;
  selectors: {
    resultContainer?: string;
    noResults?: string;
    name?: string;
    address?: string;
    phone?: string;
    email?: string;
    age?: string;
    relatives?: string;
  };
  requiresCaptcha: boolean;
  difficulty: 'easy' | 'medium' | 'hard';
  rateLimitMs: number;
}

// Supported people search sites
export const SUPPORTED_SITES: SiteConfig[] = [
  {
    name: 'Spokeo',
    domain: 'spokeo.com',
    baseUrl: 'https://www.spokeo.com',
    searchPath: '/search',
    method: 'GET',
    searchParamName: 'q',
    selectors: {
      resultContainer: '.search-results .result',
      name: '.name',
      address: '.address',
      phone: '.phone',
      email: '.email',
    },
    requiresCaptcha: true,
    difficulty: 'medium',
    rateLimitMs: 5000,
  },
  {
    name: 'BeenVerified',
    domain: 'beenverified.com',
    baseUrl: 'https://www.beenverified.com',
    searchPath: '/people/search',
    method: 'POST',
    searchParamName: 'search',
    selectors: {
      resultContainer: '.results-section .result-item',
      name: '.name',
      address: '.address',
      phone: '.phone',
    },
    requiresCaptcha: true,
    difficulty: 'hard',
    rateLimitMs: 8000,
  },
  {
    name: 'TruthFinder',
    domain: 'truthfinder.com',
    baseUrl: 'https://www.truthfinder.com',
    searchPath: '/people-search',
    method: 'GET',
    searchParamName: 'name',
    selectors: {
      resultContainer: '.results .result-card',
      name: '.name-heading',
      address: '.current-address',
      phone: '.phone-number',
    },
    requiresCaptcha: true,
    difficulty: 'hard',
    rateLimitMs: 8000,
  },
  {
    name: 'Intelius',
    domain: 'intelius.com',
    baseUrl: 'https://www.intelius.com',
    searchPath: '/people-search',
    method: 'GET',
    searchParamName: 'name',
    selectors: {
      resultContainer: '.results-list .result',
      name: '.name',
      address: '.address',
      phone: '.phone',
    },
    requiresCaptcha: true,
    difficulty: 'medium',
    rateLimitMs: 6000,
  },
  {
    name: 'Whitepages',
    domain: 'whitepages.com',
    baseUrl: 'https://www.whitepages.com',
    searchPath: '/people',
    method: 'GET',
    searchParamName: 'name',
    selectors: {
      resultContainer: '.results .result',
      name: '.name',
      address: '.address',
      phone: '.phone',
    },
    requiresCaptcha: false,
    difficulty: 'easy',
    rateLimitMs: 3000,
  },
  {
    name: 'AnyWho',
    domain: 'anywho.com',
    baseUrl: 'https://www.anywho.com',
    searchPath: '/people',
    method: 'GET',
    searchParamName: 'name',
    selectors: {
      resultContainer: '.results-list .result',
      name: '.name',
      address: '.address',
      phone: '.phone',
    },
    requiresCaptcha: false,
    difficulty: 'easy',
    rateLimitMs: 2000,
  },
  {
    name: 'Zabasearch',
    domain: 'zabasearch.com',
    baseUrl: 'https://www.zabasearch.com',
    searchPath: '/people',
    method: 'GET',
    searchParamName: 'name',
    selectors: {
      resultContainer: '.results .result-item',
      name: '.name',
      address: '.address',
    },
    requiresCaptcha: false,
    difficulty: 'easy',
    rateLimitMs: 2000,
  },
  {
    name: 'FastPeopleSearch',
    domain: 'fastpeoplesearch.com',
    baseUrl: 'https://www.fastpeoplesearch.com',
    searchPath: '/search',
    method: 'GET',
    searchParamName: 'name',
    selectors: {
      resultContainer: '.search-results .card',
      name: '.card-header .name',
      address: '.card-section .address',
      phone: '.card-section .phone',
    },
    requiresCaptcha: false,
    difficulty: 'easy',
    rateLimitMs: 2000,
  },
  {
    name: 'That's Them',
    domain: 'thatsthem.com',
    baseUrl: 'https://thatsthem.com',
    searchPath: '/name-search',
    method: 'GET',
    searchParamName: 'name',
    selectors: {
      resultContainer: '.results .result',
      name: '.name',
      address: '.location',
    },
    requiresCaptcha: false,
    difficulty: 'easy',
    rateLimitMs: 2000,
  },
  {
    name: 'Classmates',
    domain: 'classmates.com',
    baseUrl: 'https://www.classmates.com',
    searchPath: '/people',
    method: 'GET',
    searchParamName: 'q',
    selectors: {
      resultContainer: '.results .person',
      name: '.name',
    },
    requiresCaptcha: false,
    difficulty: 'easy',
    rateLimitMs: 2000,
  },
];

export class PeopleSearchScanner {
  private browser: Browser | null = null;
  private parser: ResultParser;
  private userAgents: string[];
  
  constructor() {
    this.parser = new ResultParser();
    this.userAgents = [
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36',
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36',
      'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36',
    ];
  }
  
  private async getBrowser(): Promise<Browser> {
    if (!this.browser) {
      this.browser = await chromium.launch({ headless: true });
    }
    return this.browser;
  }
  
  private getRandomUserAgent(): string {
    return this.userAgents[Math.floor(Math.random() * this.userAgents.length)];
  }
  
  private buildSearchUrl(site: SiteConfig, query: SearchQuery): string {
    const params = new URLSearchParams();
    
    if (query.firstName && query.lastName) {
      params.set(site.searchParamName, `${query.firstName} ${query.lastName}`);
    }
    if (query.city) params.set('city', query.city);
    if (query.state) params.set('state', query.state);
    if (query.zip) params.set('zip', query.zip);
    
    return `${site.baseUrl}${site.searchPath}?${params.toString()}`;
  }
  
  async scanSite(site: SiteConfig, query: SearchQuery): Promise<ScanResult> {
    const id = uuidv4();
    const startTime = Date.now();
    const result: ScanResult = {
      id,
      query,
      site: site.name,
      siteUrl: this.buildSearchUrl(site, query),
      found: false,
      confidence: 0,
      data: {},
      timestamp: new Date(),
      responseTimeMs: 0,
    };
    
    try {
      // Respect rate limit
      await this.sleep(site.rateLimitMs);
      
      const browser = await this.getBrowser();
      const context = await browser.newContext({
        userAgent: this.getRandomUserAgent(),
      });
      
      const page = await context.newPage();
      
      // Set shorter timeout for responsiveness
      await page.goto(result.siteUrl, { 
        timeout: 30000,
        waitUntil: 'domcontentloaded' 
      });
      
      // Wait for results or no-results state
      try {
        if (site.selectors.noResults) {
          const noResults = await page.$(site.selectors.noResults);
          if (noResults) {
            result.found = false;
            result.confidence = 0;
            result.data = {};
            return result;
          }
        }
        
        if (site.selectors.resultContainer) {
          const results = await page.$$(site.selectors.resultContainer);
          if (results.length === 0) {
            result.found = false;
            result.confidence = 0;
            return result;
          }
        }
        
        // Extract data
        result.data = await this.parser.parsePeopleSearchResults(page, site);
        result.found = true;
        result.confidence = this.calculateConfidence(result.data);
        
      } catch (parseError) {
        result.errorMessage = `Parse error: ${parseError}`;
      }
      
      await page.close();
      await context.close();
      
    } catch (error: any) {
      result.errorMessage = error.message;
      result.confidence = 0;
    }
    
    result.responseTimeMs = Date.now() - startTime;
    return result;
  }
  
  /**
   * Scan all sites for a given query
   */
  async scanAll(query: SearchQuery, options?: {
    sites?: string[];
    concurrency?: number;
    onProgress?: (site: string, progress: number) => void;
  }): Promise<ScanResult[]> {
    const sites = options?.sites 
      ? SUPPORTED_SITES.filter(s => options.sites!.includes(s.name.toLowerCase()))
      : SUPPORTED_SITES.filter(s => !s.requiresCaptcha); // Skip captcha sites by default
    
    const results: ScanResult[] = [];
    const concurrency = options?.concurrency || 2;
    
    // Process in batches
    for (let i = 0; i < sites.length; i += concurrency) {
      const batch = sites.slice(i, i + concurrency);
      const batchPromises = batch.map(async (site) => {
        const result = await this.scanSite(site, query);
        options?.onProgress?.(site.name, (i + batch.indexOf(site) + 1) / sites.length);
        return result;
      });
      
      const batchResults = await Promise.all(batchPromises);
      results.push(...batchResults);
    }
    
    return results;
  }
  
  /**
   * Scan a specific person by name
   */
  async scanByName(firstName: string, lastName: string, location?: {
    city?: string;
    state?: string;
    zip?: string;
  }): Promise<ScanResult[]> {
    const query: SearchQuery = {
      firstName,
      lastName,
      ...location,
    };
    
    return this.scanAll(query);
  }
  
  /**
   * Scan by phone number
   */
  async scanByPhone(phone: string): Promise<ScanResult[]> {
    const query: SearchQuery = { phone };
    
    // Only use sites that support phone search
    const phoneSites = SUPPORTED_SITES.filter(s => 
      s.domain === 'spokeo.com' || 
      s.domain === 'beenverified.com' ||
      s.domain === 'intelius.com'
    );
    
    return this.scanAll(query, { sites: phoneSites.map(s => s.name.toLowerCase()) });
  }
  
  /**
   * Scan by email
   */
  async scanByEmail(email: string): Promise<ScanResult[]> {
    const query: SearchQuery = { email };
    
    // Only use sites that support email search
    const emailSites = SUPPORTED_SITES.filter(s => 
      s.domain === 'spokeo.com'
    );
    
    return this.scanAll(query, { sites: emailSites.map(s => s.name.toLowerCase()) });
  }
  
  /**
   * Calculate confidence score based on data completeness
   */
  private calculateConfidence(data: ExtractedData): number {
    let score = 0;
    let maxScore = 0;
    
    // Name (10 points)
    if (data.fullName || (data.firstName && data.lastName)) {
      score += 10;
    }
    maxScore += 10;
    
    // Address (20 points)
    if (data.currentAddress?.city && data.currentAddress?.state) {
      score += 20;
    } else if (data.currentAddress?.city || data.currentAddress?.state) {
      score += 10;
    }
    maxScore += 20;
    
    // Phone (15 points)
    if (data.phoneNumbers && data.phoneNumbers.length > 0) {
      score += 15;
    }
    maxScore += 15;
    
    // Email (15 points)
    if (data.emailAddresses && data.emailAddresses.length > 0) {
      score += 15;
    }
    maxScore += 15;
    
    // DOB (15 points)
    if (data.dateOfBirth || data.age || data.birthYear) {
      score += 15;
    }
    maxScore += 15;
    
    // Relatives (15 points)
    if (data.relatives && data.relatives.length > 0) {
      score += 15;
    }
    maxScore += 15;
    
    // Previous addresses (10 points)
    if (data.previousAddresses && data.previousAddresses.length > 0) {
      score += 10;
    }
    maxScore += 10;
    
    return score / maxScore;
  }
  
  private sleep(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms));
  }
  
  async close(): Promise<void> {
    if (this.browser) {
      await this.browser.close();
      this.browser = null;
    }
  }
}

export default PeopleSearchScanner;
