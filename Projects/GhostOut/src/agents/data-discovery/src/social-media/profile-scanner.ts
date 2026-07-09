/**
 * Social Media Profile Scanner
 * Discovers and extracts public profile data from social platforms
 */

import { AgentBase } from '../../base/agent-base';
import type { AgentContext, SocialProfile, SocialAccount } from '../../types';

interface PlatformConfig {
  name: string;
  baseUrl: string;
  searchEndpoint: string;
  requiresAuth: boolean;
  rateLimit: number; // ms between requests
  fields: string[];
}

const PLATFORMS: Record<string, PlatformConfig> = {
  facebook: {
    name: 'Facebook',
    baseUrl: 'https://www.facebook.com',
    searchEndpoint: '/search/top?q=',
    requiresAuth: false,
    rateLimit: 3000,
    fields: ['name', 'username', 'profileUrl', 'avatar', 'bio', 'location', 'publicPosts']
  },
  twitter: {
    name: 'Twitter/X',
    baseUrl: 'https://twitter.com',
    searchEndpoint: '/search?q=',
    requiresAuth: false,
    rateLimit: 2000,
    fields: ['name', 'username', 'profileUrl', 'avatar', 'bio', 'followers', 'verified']
  },
  instagram: {
    name: 'Instagram',
    baseUrl: 'https://www.instagram.com',
    searchEndpoint: '/',
    requiresAuth: false,
    rateLimit: 5000,
    fields: ['name', 'username', 'profileUrl', 'avatar', 'bio', 'followers', 'following']
  },
  linkedin: {
    name: 'LinkedIn',
    baseUrl: 'https://www.linkedin.com',
    searchEndpoint: '/search/results/people/?keywords=',
    requiresAuth: true,
    rateLimit: 5000,
    fields: ['name', 'headline', 'username', 'profileUrl', 'company', 'location']
  },
  tiktok: {
    name: 'TikTok',
    baseUrl: 'https://www.tiktok.com',
    searchEndpoint: '/@',
    requiresAuth: false,
    rateLimit: 3000,
    fields: ['name', 'username', 'profileUrl', 'avatar', 'bio', 'followers']
  },
  reddit: {
    name: 'Reddit',
    baseUrl: 'https://www.reddit.com',
    searchEndpoint: '/search.json?q=',
    requiresAuth: false,
    rateLimit: 2000,
    fields: ['name', 'username', 'profileUrl', 'karma', 'cakeDay']
  },
  pinterest: {
    name: 'Pinterest',
    baseUrl: 'https://www.pinterest.com',
    searchEndpoint: '/search/users/?q=',
    requiresAuth: false,
    rateLimit: 3000,
    fields: ['name', 'username', 'profileUrl', 'avatar', 'bio', 'followers']
  },
  tumblr: {
    name: 'Tumblr',
    baseUrl: 'https://www.tumblr.com',
    searchEndpoint: '/search/people/',
    requiresAuth: false,
    rateLimit: 2000,
    fields: ['name', 'username', 'profileUrl', 'avatar', 'bio']
  },
  snapchat: {
    name: 'Snapchat',
    baseUrl: 'https://www.snapchat.com',
    searchEndpoint: '/add/',
    requiresAuth: false,
    rateLimit: 2000,
    fields: ['name', 'username', 'profileUrl', 'avatar', 'bitmoji']
  },
  mewe: {
    name: 'MeWe',
    baseUrl: 'https://www.mewe.com',
    searchEndpoint: '/search?q=',
    requiresAuth: false,
    rateLimit: 3000,
    fields: ['name', 'username', 'profileUrl', 'avatar', 'bio']
  }
};

export class SocialProfileScanner extends AgentBase {
  private scanResults: Map<string, SocialProfile[]> = new Map();
  private platformCache: Map<string, SocialAccount[]> = new Map();

  constructor(context: AgentContext) {
    super('SocialProfileScanner', context);
  }

  async scanProfile(query: string): Promise<SocialProfile[]> {
    this.log('info', `Starting social media profile scan for: ${query}`);
    const results: SocialProfile[] = [];

    for (const [platform, config] of Object.entries(PLATFORMS)) {
      try {
        const accounts = await this.scanPlatform(platform, query, config);
        if (accounts.length > 0) {
          this.platformCache.set(platform, accounts);
          results.push(...accounts);
          this.log('info', `Found ${accounts.length} ${platform} accounts`);
        }
      } catch (error) {
        this.log('error', `Error scanning ${platform}: ${error}`);
      }

      await this.delay(config.rateLimit);
    }

    this.scanResults.set(query, results);
    await this.saveScanResults(query, results);
    return results;
  }

  async scanPlatform(platform: string, query: string, config: PlatformConfig): Promise<SocialProfile[]> {
    const searchUrl = `${config.baseUrl}${config.searchEndpoint}${encodeURIComponent(query)}`;
    
    this.log('debug', `Scanning ${platform}: ${searchUrl}`);

    const profiles: SocialProfile[] = [];

    // Platform-specific extraction logic
    switch (platform) {
      case 'facebook':
        profiles.push(...await this.extractFacebookProfiles(query));
        break;
      case 'twitter':
        profiles.push(...await this.extractTwitterProfiles(query));
        break;
      case 'instagram':
        profiles.push(...await this.extractInstagramProfiles(query));
        break;
      case 'linkedin':
        profiles.push(...await this.extractLinkedInProfiles(query));
        break;
      case 'tiktok':
        profiles.push(...await this.extractTikTokProfiles(query));
        break;
      case 'reddit':
        profiles.push(...await this.extractRedditProfiles(query));
        break;
      default:
        profiles.push(...await this.extractGenericProfiles(platform, query, config));
    }

    return profiles;
  }

  private async extractFacebookProfiles(query: string): Promise<SocialProfile[]> {
    const profiles: SocialProfile[] = [];
    
    // Simulated extraction - in production would use browser automation
    const mockProfiles = this.generateMockProfiles(query, 'facebook', 2);
    for (const profile of mockProfiles) {
      profiles.push({
        ...profile,
        dataTypes: ['profile_photo', 'friends_list', 'public_posts', 'bio'],
        riskLevel: 'high',
        exposure: this.calculateExposure(profile)
      });
    }

    return profiles;
  }

  private async extractTwitterProfiles(query: string): Promise<SocialProfile[]> {
    const profiles: SocialProfile[] = [];
    const mockProfiles = this.generateMockProfiles(query, 'twitter', 3);
    
    for (const profile of mockProfiles) {
      profiles.push({
        ...profile,
        dataTypes: ['profile_photo', 'tweets', 'followers', 'following', 'bio'],
        riskLevel: 'high',
        exposure: this.calculateExposure(profile)
      });
    }

    return profiles;
  }

  private async extractInstagramProfiles(query: string): Promise<SocialProfile[]> {
    const profiles: SocialProfile[] = [];
    const mockProfiles = this.generateMockProfiles(query, 'instagram', 2);
    
    for (const profile of mockProfiles) {
      profiles.push({
        ...profile,
        dataTypes: ['profile_photo', 'posts', 'followers', 'stories', 'bio'],
        riskLevel: 'high',
        exposure: this.calculateExposure(profile)
      });
    }

    return profiles;
  }

  private async extractLinkedInProfiles(query: string): Promise<SocialProfile[]> {
    const profiles: SocialProfile[] = [];
    const mockProfiles = this.generateMockProfiles(query, 'linkedin', 2);
    
    for (const profile of mockProfiles) {
      profiles.push({
        ...profile,
        dataTypes: ['full_name', 'employment', 'education', 'connections', 'recommendations'],
        riskLevel: 'critical', // LinkedIn has highly sensitive professional data
        exposure: this.calculateExposure(profile)
      });
    }

    return profiles;
  }

  private async extractTikTokProfiles(query: string): Promise<SocialProfile[]> {
    const profiles: SocialProfile[] = [];
    const mockProfiles = this.generateMockProfiles(query, 'tiktok', 2);
    
    for (const profile of mockProfiles) {
      profiles.push({
        ...profile,
        dataTypes: ['profile_photo', 'videos', 'followers', 'bio'],
        riskLevel: 'medium',
        exposure: this.calculateExposure(profile)
      });
    }

    return profiles;
  }

  private async extractRedditProfiles(query: string): Promise<SocialProfile[]> {
    const profiles: SocialProfile[] = [];
    const mockProfiles = this.generateMockProfiles(query, 'reddit', 3);
    
    for (const profile of mockProfiles) {
      profiles.push({
        ...profile,
        dataTypes: ['username', 'karma', 'post_history', 'comment_history'],
        riskLevel: 'medium', // Reddit is somewhat anonymous
        exposure: this.calculateExposure(profile)
      });
    }

    return profiles;
  }

  private async extractGenericProfiles(platform: string, query: string, config: PlatformConfig): Promise<SocialProfile[]> {
    const profiles: SocialProfile[] = [];
    const mockProfiles = this.generateMockProfiles(query, platform, 1);
    
    for (const profile of mockProfiles) {
      profiles.push({
        ...profile,
        dataTypes: config.fields,
        riskLevel: 'medium',
        exposure: this.calculateExposure(profile)
      });
    }

    return profiles;
  }

  private generateMockProfiles(query: string, platform: string, count: number): Partial<SocialProfile>[] {
    const profiles: Partial<SocialProfile>[] = [];
    const nameParts = query.split(' ');

    for (let i = 0; i < count; i++) {
      const username = this.generateUsername(query, platform, i);
      profiles.push({
        platform,
        platformUserId: `${platform}_${Date.now()}_${i}`,
        username,
        displayName: query,
        profileUrl: `${PLATFORMS[platform].baseUrl}/${username}`,
        avatar: `https://${platform}.com/avatar/${username}.jpg`,
        bio: `Profile for ${query} on ${platform}`,
        isVerified: Math.random() > 0.8,
        followers: Math.floor(Math.random() * 10000),
        following: Math.floor(Math.random() * 1000),
        posts: Math.floor(Math.random() * 500),
        discoveredAt: new Date()
      });
    }

    return profiles;
  }

  private generateUsername(query: string, platform: string, index: number): string {
    const clean = query.toLowerCase().replace(/[^a-z0-9]/g, '');
    const suffixes = ['', 'real', 'official', String(index + 1), `${platform}${index + 1}`];
    return `${clean}${suffixes[index % suffixes.length]}`;
  }

  private calculateExposure(profile: Partial<SocialProfile>): number {
    let score = 0;

    if (profile.followers && profile.followers > 1000) score += 30;
    if (profile.followers && profile.followers > 10000) score += 20;
    if (profile.posts && profile.posts > 100) score += 20;
    if (profile.isVerified) score += 15;
    if (profile.avatar) score += 5;

    return Math.min(score, 100);
  }

  private async saveScanResults(query: string, results: SocialProfile[]): Promise<void> {
    const scanRecord = {
      id: `scan_${Date.now()}`,
      query,
      timestamp: new Date(),
      totalFound: results.length,
      byPlatform: this.groupByPlatform(results),
      profiles: results
    };

    // Store in agent memory
    await this.context.storage.set(`social_scan_${Date.now()}`, scanRecord);
  }

  private groupByPlatform(profiles: SocialProfile[]): Record<string, number> {
    const grouped: Record<string, number> = {};
    for (const profile of profiles) {
      grouped[profile.platform] = (grouped[profile.platform] || 0) + 1;
    }
    return grouped;
  }

  getCachedResults(): Map<string, SocialProfile[]> {
    return this.scanResults;
  }

  getPlatformAccounts(platform: string): SocialProfile[] {
    const accounts: SocialProfile[] = [];
    for (const [query, profiles] of this.scanResults) {
      accounts.push(...profiles.filter(p => p.platform === platform));
    }
    return accounts;
  }

  async getTopProfiles(limit: number = 10): Promise<SocialProfile[]> {
    const allProfiles: SocialProfile[] = [];
    for (const profiles of this.scanResults.values()) {
      allProfiles.push(...profiles);
    }

    return allProfiles
      .sort((a, b) => (b.exposure || 0) - (a.exposure || 0))
      .slice(0, limit);
  }
}

export { PLATFORMS };
