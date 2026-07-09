/**
 * Domain & DNS Discovery Scanner
 * Part of Data Discovery Module - Letter E
 * 
 * Discovers domains, subdomains, and DNS records associated with the target
 */

import dns from 'dns';
import { promisify } from 'util';

const resolve4 = promisify(dns.resolve4);
const resolve6 = promisify(dns.resolve6);
const resolveMx = promisify(dns.resolveMx);
const resolveTxt = promisify(dns.resolveTxt);
const resolveNs = promisify(dns.resolveNs);
const resolveCname = promisify(dns.resolveCname);
const reverseDns = promisify(dns.reverse);

export interface DomainInfo {
  domain: string;
  ipAddresses: string[];
  mxRecords: string[];
  txtRecords: string[];
  nsRecords: string[];
  subdomains: string[];
  discoveryMethod: string;
  foundAt: Date;
}

export interface DnsRecord {
  type: 'A' | 'AAAA' | 'MX' | 'TXT' | 'NS' | 'CNAME' | 'SOA';
  value: string;
  ttl: number;
}

export class DomainDnsScanner {
  private commonSubdomains = [
    'www', 'mail', 'ftp', 'admin', 'blog', 'dev', 'staging', 'test',
    'api', 'app', 'mobile', 'cdn', 'static', 'assets', 'img', 'images',
    'secure', 'login', 'auth', 'oauth', 'sso', 'dashboard', 'portal',
    'shop', 'store', 'cart', 'checkout', 'payment', 'billing'
  ];

  /**
   * Perform comprehensive domain discovery for a name
   */
  async discoverDomains(name: string): Promise<DomainInfo[]> {
    const results: DomainInfo[] = [];
    
    // Generate potential domains
    const tlds = ['.com', '.net', '.org', '.io', '.me', '.us', '.info'];
    const variations = this.generateDomainVariations(name);
    
    for (const domain of variations) {
      for (const tld of tlds) {
        const fullDomain = domain + tld;
        try {
          const info = await this.scanDomain(fullDomain);
          if (info) {
            results.push(info);
          }
        } catch (e) {
          // Domain doesn't exist, skip
        }
      }
    }
    
    return results;
  }

  /**
   * Scan a specific domain for DNS records
   */
  async scanDomain(domain: string): Promise<DomainInfo | null> {
    try {
      const info: DomainInfo = {
        domain,
        ipAddresses: [],
        mxRecords: [],
        txtRecords: [],
        nsRecords: [],
        subdomains: [],
        discoveryMethod: 'dns_scan',
        foundAt: new Date()
      };

      // Resolve A records
      try {
        info.ipAddresses = await resolve4(domain);
      } catch (e) {
        // No A records
      }

      // Resolve MX records
      try {
        info.mxRecords = await resolveMx(domain);
      } catch (e) {
        // No MX records
      }

      // Resolve TXT records
      try {
        info.txtRecords = await resolveTxt(domain);
      } catch (e) {
        // No TXT records
      }

      // Resolve NS records
      try {
        info.nsRecords = await resolveNs(domain);
      } catch (e) {
        // No NS records
      }

      // Scan common subdomains
      for (const subdomain of this.commonSubdomains) {
        const fullSubdomain = `${subdomain}.${domain}`;
        try {
          await resolve4(fullSubdomain);
          info.subdomains.push(fullSubdomain);
        } catch (e) {
          // Subdomain doesn't exist
        }
      }

      return info.ipAddresses.length > 0 ? info : null;
    } catch (e) {
      return null;
    }
  }

  /**
   * Generate domain name variations
   */
  private generateDomainVariations(name: string): string[] {
    const parts = name.toLowerCase().split(/\s+/);
    const variations: string[] = [];
    
    // Full name with hyphens and dots
    variations.push(name.toLowerCase().replace(/\s+/g, '-'));
    variations.push(name.toLowerCase().replace(/\s+/g, ''));
    variations.push(name.toLowerCase().replace(/\s+/g, '.'));
    
    // First name only
    if (parts.length > 1) {
      variations.push(parts[0]);
    }
    
    // Last name only
    if (parts.length > 1) {
      variations.push(parts[parts.length - 1]);
    }
    
    // First + last initials
    if (parts.length > 1) {
      variations.push(parts[0][0] + parts[parts.length - 1]);
    }
    
    // Remove duplicates
    return [...new Set(variations)];
  }

  /**
   * Perform reverse DNS lookup
   */
  async reverseLookup(ip: string): Promise<string[]> {
    try {
      return await reverseDns(ip);
    } catch (e) {
      return [];
    }
  }

  /**
   * Check for email patterns in DNS records
   */
  async findEmailPatterns(domain: string): Promise<string[]> {
    const patterns: string[] = [];
    
    try {
      const txtRecords = await resolveTxt(domain);
      for (const record of txtRecords) {
        // Look for SPF, DKIM, DMARC records
        if (record.join('').includes('@')) {
          patterns.push(record.join(''));
        }
      }
    } catch (e) {
      // No TXT records
    }
    
    return patterns;
  }
}

export default DomainDnsScanner;
