/**
 * Shared Types for Orchestration Module
 */

// Privacy Profile
export interface PrivacyProfile {
  id: string;
  fullName: string;
  email: string;
  phone?: string;
  currentAddress?: string;
  previousAddresses?: string[];
  dob?: string;
  city?: string;
  state?: string;
  zip?: string;
  jurisdiction: string;
  createdAt: Date;
  updatedAt: Date;
}

// Discovery Result
export interface DiscoveryResult {
  id: string;
  type: string;
  source: string;
  sourceType: 'broker' | 'people_search' | 'social_media' | 'government' | 'search_engine' | 'other';
  data: unknown;
  confidence: number;
  url?: string;
  foundAt: Date;
  metadata?: Record<string, unknown>;
}

// Removal Request
export interface RemovalRequest {
  id: string;
  sourceId: string;
  sourceName: string;
  sourceType: string;
  jurisdiction: string;
  requestType: 'opt_out' | 'delete' | 'access' | 'correct' | 'portability';
  status: 'pending' | 'sent' | 'acknowledged' | 'completed' | 'rejected' | 'escalated';
  sentAt?: Date;
  completedAt?: Date;
  followupCount: number;
  createdAt: Date;
}

// Breach Record
export interface BreachRecord {
  id: string;
  name: string;
  domain?: string;
  breachDate?: Date;
  discoveredDate?: Date;
  affectedData: string[];
  exposedRecords?: number;
  description?: string;
  dataTypes?: string[];
  source?: string;
  addedAt: Date;
}

// Alert
export interface Alert {
  id: string;
  type: 'breach' | 'finding' | 'removal' | 'system' | 'reminder';
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  title: string;
  message: string;
  sourceId?: string;
  actionRequired?: boolean;
  dismissed?: boolean;
  createdAt: Date;
  readAt?: Date;
}

// Scheduled Report
export interface ScheduledReport {
  id: string;
  name: string;
  type: 'daily' | 'weekly' | 'monthly';
  format: 'json' | 'html' | 'pdf';
  recipients?: string[];
  enabled: boolean;
  lastRun?: Date;
  nextRun?: Date;
  createdAt: Date;
}
