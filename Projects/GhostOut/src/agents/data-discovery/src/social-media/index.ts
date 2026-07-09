/**
 * Social Media Discovery Module
 * Profile scanning, removal request generation, and account monitoring
 */

export * from './profile-scanner';
export * from './removal-generator';

// Module information
export const SOCIAL_MEDIA_VERSION = '1.0.0';
export const SUPPORTED_PLATFORMS = [
  'facebook', 'twitter', 'instagram', 'linkedin',
  'tiktok', 'reddit', 'pinterest', 'tumblr',
  'snapchat', 'mewe', 'youtube', 'threads'
] as const;

export type SocialPlatform = typeof SUPPORTED_PLATFORMS[number];
