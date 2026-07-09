/**
 * Social Media Removal Request Generator
 * Generates platform-specific removal requests for GDPR/CCPA compliance
 */

import { AgentBase } from '../../base/agent-base';
import type { AgentContext, RemovalRequest } from '../../types';

interface PlatformRemovalProcess {
  platform: string;
  method: 'form' | 'email' | 'phone' | 'postal' | ' automated';
  url?: string;
  email?: string;
  phone?: string;
  address?: string;
  responseTime: string;
  successRate: number;
  requiredInfo: string[];
  templates: {
    subject: string;
    body: string;
  };
}

const REMOVAL_PROCESSES: Record<string, PlatformRemovalProcess> = {
  facebook: {
    platform: 'Facebook',
    method: 'form',
    url: 'https://www.facebook.com/help/delete_account',
    responseTime: '14-30 days',
    successRate: 0.85,
    requiredInfo: ['full_name', 'email', 'date_of_birth', 'profile_url'],
    templates: {
      subject: 'Account Deletion Request - GDPR Article 17',
      body: `Dear Facebook Data Protection Officer,

I hereby request the erasure of my personal data pursuant to Article 17 of the General Data Protection Regulation (GDPR).

ACCOUNT DETAILS:
- Name: {full_name}
- Email: {email}
- Profile URL: {profile_url}
- Date of Birth: {dob}

DATA CATEGORIES TO BE DELETED:
1. All personal profile information
2. Photos and videos posted by me
3. Messages and conversations
4. Friends list and connections
5. Activity history and search logs
6. Any data collected via pixels or trackers
7. Data shared with third-party apps

I request confirmation of deletion and a report of all data erased within 30 days per GDPR requirements.

Sincerely,
{full_name}`
    }
  },
  instagram: {
    platform: 'Instagram',
    method: 'form',
    url: 'https://help.instagram.com/370819133335950',
    responseTime: '30 days',
    successRate: 0.80,
    requiredInfo: ['full_name', 'email', 'username'],
    templates: {
      subject: 'Data Erasure Request - Instagram',
      body: `Dear Instagram/Meta Data Protection Team,

I request the deletion of my Instagram account and all associated personal data pursuant to GDPR Article 17.

ACCOUNT:
- Username: {username}
- Email: {email}
- Full Name: {full_name}

Please delete ALL data associated with this account including:
- Profile information
- Photos, videos, stories
- Direct messages
- Comments and likes
- Metadata and activity logs
- Data shared with advertisers

Confirmation required.

Sincerely`
    }
  },
  twitter: {
    platform: 'Twitter/X',
    method: 'form',
    url: 'https://twitter.com/settings/account/contact_us',
    responseTime: '14-30 days',
    successRate: 0.75,
    requiredInfo: ['full_name', 'email', 'username', 'phone'],
    templates: {
      subject: 'Account Deletion & Data Erasure Request',
      body: `Dear X Corp Privacy Team,

I request immediate deletion of my account and all associated data.

ACCOUNT: @{username}
EMAIL: {email}

Delete pursuant to:
- GDPR Article 17
- CCPA California Civil Code Section 1798.105

Delete all:
- Tweets, retweets, likes
- Direct messages
- Profile data
- Advertiser data
- Location history
- Device information
- Login history

Provide confirmation.

-{full_name}`
    }
  },
  linkedin: {
    platform: 'LinkedIn',
    method: 'form',
    url: 'https://www.linkedin.com/help/linkedin/ask/privacy',
    responseTime: '30 days',
    successRate: 0.70,
    requiredInfo: ['full_name', 'email', 'profile_url', 'date_of_birth'],
    templates: {
      subject: 'GDPR Data Erasure Request - LinkedIn Member',
      body: `Dear LinkedIn Privacy Team,

I request complete deletion of my LinkedIn profile and personal data under GDPR Article 17.

PROFILE: {profile_url}
NAME: {full_name}
EMAIL: {email}

Request deletion of:
- Profile information
- Connections and messages
- Job applications and history
- InMail messages
- endorsements and recommendations
- Any data shared with recruiters
- All analytics on my activity

This is a formal erasure request.

-{full_name}`
    }
  },
  tiktok: {
    platform: 'TikTok',
    method: 'form',
    url: 'https://www.tiktok.com/legal/report/privacy',
    responseTime: '14 days',
    successRate: 0.65,
    requiredInfo: ['full_name', 'email', 'username', 'device_id'],
    templates: {
      subject: 'Data Deletion Request - TikTok',
      body: `Dear TikTok Privacy Team,

I request deletion of my TikTok account and data under GDPR/CCPA.

ACCOUNT: @{username}
EMAIL: {email}

Delete all:
- Profile data
- Videos and drafts
- Messages
- Liked content
- Browsing history
- Device data
- Ad profile

-{full_name}`
    }
  },
  google: {
    platform: 'Google (YouTube, etc)',
    method: 'form',
    url: 'https://takeout.google.com/',
    responseTime: '30-60 days',
    successRate: 0.90,
    requiredInfo: ['full_name', 'email'],
    templates: {
      subject: 'Account Deletion & Data Export Request',
      body: `Dear Google Privacy Team,

I request:
1. Complete account deletion
2. Export of all data before deletion
3. Deletion from all Google services

EMAIL: {email}
NAME: {full_name}

-{full_name}`
    }
  }
};

export class RemovalGenerator extends AgentBase {
  private generatedRequests: RemovalRequest[] = [];

  constructor(context: AgentContext) {
    super('RemovalGenerator', context);
  }

  async generateRequests(profiles: { platform: string; username: string; profileUrl: string }[]): Promise<RemovalRequest[]> {
    this.log('info', `Generating removal requests for ${profiles.length} profiles`);
    const requests: RemovalRequest[] = [];

    for (const profile of profiles) {
      const platformKey = this.normalizePlatformKey(profile.platform);
      const process = REMOVAL_PROCESSES[platformKey];

      if (process) {
        const request = await this.generateRequest(profile, process);
        requests.push(request);
        this.generatedRequests.push(request);
      } else {
        this.log('warn', `No removal process found for platform: ${profile.platform}`);
      }
    }

    return requests;
  }

  async generateRequest(profile: { platform: string; username: string; profileUrl: string }, process: PlatformRemovalProcess): Promise<RemovalRequest> {
    const userData = await this.context.storage.get('user_profile') || {};

    const request: RemovalRequest = {
      id: `removal_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`,
      platform: process.platform,
      accountIdentifier: profile.username,
      profileUrl: profile.profileUrl,
      method: process.method,
      status: 'draft',
      priority: this.calculatePriority(process),
      estimatedCompletion: this.calculateETA(process),
      dataCategories: this.getDataCategories(process.platform),
      legalBasis: ['GDPR Article 17', 'CCPA Section 1798.105'],
      createdAt: new Date(),
      expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000) // 30 days
    };

    return request;
  }

  generateEmail(profile: { platform: string; username: string; profileUrl: string }, process: PlatformRemovalProcess): { subject: string; body: string } {
    const userData = this.context.state.userProfile || {
      full_name: '[YOUR NAME]',
      email: '[YOUR EMAIL]',
      dob: '[YOUR DOB]',
      username: profile.username,
      profile_url: profile.profileUrl
    };

    const subject = process.templates.subject;
    const body = process.templates.body
      .replace(/{full_name}/g, userData.full_name)
      .replace(/{email}/g, userData.email)
      .replace(/{dob}/g, userData.dob || '')
      .replace(/{username}/g, profile.username)
      .replace(/{profile_url}/g, profile.profileUrl);

    return { subject, body };
  }

  private normalizePlatformKey(platform: string): string {
    const platformMap: Record<string, string> = {
      'facebook': 'facebook',
      'fb': 'facebook',
      'instagram': 'instagram',
      'ig': 'instagram',
      'twitter': 'twitter',
      'x': 'twitter',
      'linkedin': 'linkedin',
      'li': 'linkedin',
      'tiktok': 'tiktok',
      'tt': 'tiktok',
      'reddit': 'google', // Simplified
      'youtube': 'google',
      'google': 'google'
    };

    return platformMap[platform.toLowerCase()] || platform.toLowerCase();
  }

  private calculatePriority(process: PlatformRemovalProcess): 'low' | 'medium' | 'high' | 'critical' {
    if (process.successRate < 0.6) return 'high';
    if (process.successRate < 0.75) return 'medium';
    return 'low';
  }

  private calculateETA(process: PlatformRemovalProcess): string {
    return process.responseTime;
  }

  private getDataCategories(platform: string): string[] {
    const categories: Record<string, string[]> = {
      facebook: ['profile_data', 'posts', 'photos', 'videos', 'messages', 'friends', 'comments', 'likes', 'ad_interests'],
      instagram: ['profile_data', 'photos', 'videos', 'stories', 'reels', 'messages', 'followers', 'ad_interests'],
      twitter: ['tweets', 'retweets', 'likes', 'messages', 'followers', 'following', 'location_data'],
      linkedin: ['profile', 'employment_history', 'education', 'connections', 'messages', 'recommendations', 'inmail'],
      tiktok: ['profile', 'videos', 'likes', 'comments', 'messages', 'device_info', 'location'],
      google: ['search_history', 'youtube_history', 'location_history', 'ads_profile', 'calendars', 'drive_files']
    };

    return categories[platform] || ['profile_data'];
  }

  getPlatformProcesses(): PlatformRemovalProcess[] {
    return Object.values(REMOVAL_PROCESSES);
  }

  getGeneratedRequests(): RemovalRequest[] {
    return this.generatedRequests;
  }
}

export { REMOVAL_PROCESSES };
