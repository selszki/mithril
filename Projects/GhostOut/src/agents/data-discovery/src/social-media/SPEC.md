# Social Media Discovery Module Specification

## Overview
Comprehensive social media profile discovery and removal request generation system for privacy protection.

## Features

### 1. Profile Scanner (`profile-scanner.ts`)
Multi-platform social media profile discovery engine.

#### Supported Platforms
- **Facebook** - Profile, friends, posts, photos
- **Twitter/X** - Tweets, followers, bio, verified status
- **Instagram** - Posts, stories, followers, reels
- **LinkedIn** - Employment, education, connections (HIGH RISK)
- **TikTok** - Videos, followers, bio
- **Reddit** - Username, karma, post history
- **Pinterest** - Pins, boards, followers
- **Tumblr** - Posts, followers, blog
- **Snapchat** - Username, bitmoji, stories
- **MeWe** - Profile, bio, connections

#### Key Classes
```typescript
class SocialProfileScanner extends AgentBase {
  scanProfile(query: string): Promise<SocialProfile[]>
  scanPlatform(platform: string, query: string, config: PlatformConfig): Promise<SocialProfile[]>
  getTopProfiles(limit: number): Promise<SocialProfile[]>
}
```

### 2. Removal Generator (`removal-generator.ts`)
Generates compliant removal requests for each platform.

#### Platform Processes
| Platform | Method | Success Rate | Response Time |
|----------|--------|--------------|---------------|
| Facebook | Form | 85% | 14-30 days |
| Instagram | Form | 80% | 30 days |
| Twitter/X | Form | 75% | 14-30 days |
| LinkedIn | Form | 70% | 30 days |
| TikTok | Form | 65% | 14 days |
| Google | Takeout | 90% | 30-60 days |

#### Request Generation
```typescript
class RemovalGenerator extends AgentBase {
  generateRequests(profiles: SocialProfile[]): Promise<RemovalRequest[]>
  generateEmail(profile: SocialProfile, process: PlatformRemovalProcess): { subject, body }
  getPlatformProcesses(): PlatformRemovalProcess[]
}
```

## Data Types Extracted per Platform

### High Sensitivity
- **LinkedIn**: Employment history, education, connections, recommendations
- **Facebook**: Friends list, direct messages, location check-ins

### Medium Sensitivity
- **Instagram**: Followers, posts, stories, bio
- **Twitter**: Tweets, followers, location

### Lower Sensitivity
- **Reddit**: Username, karma (pseudonymous)

## Risk Classification

| Risk Level | Platforms | Data Value |
|------------|-----------|-------------|
| Critical | LinkedIn | Professional + personal |
| High | Facebook, Instagram, Twitter | Personal + social |
| Medium | TikTok, Reddit, Pinterest | Behavioral data |

## Usage Example

```typescript
const scanner = new SocialProfileScanner(context);
const profiles = await scanner.scanProfile('John Doe');

const generator = new RemovalGenerator(context);
const requests = await generator.generateRequests(profiles);

// Send removal emails
for (const request of requests) {
  const { subject, body } = generator.generateEmail(request);
  // Send via email
}
```

## Dependencies
- Playwright (browser automation for scraping)
- AgentBase (parent class)

## Environment Variables
- `SCRAPINGAIO_API_KEY` (optional, for premium scraping)
- `LINKEDIN_COOKIES` (for authenticated LinkedIn access)
