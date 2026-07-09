/**
 * Thread Coverage Matrix
 * Part of Data Discovery Module - Letter I
 * 
 * Tracks all data exposure channels and their removal status
 */

export interface DataChannel {
  id: string;
  name: string;
  type: 'search_engine' | 'social_media' | 'data_broker' | 'people_search' | 'background_check' | 'government' | 'court_record' | 'financial' | 'other';
  url?: string;
  found: boolean;
  foundDate?: Date;
  removalRequested: boolean;
  removalDate?: Date;
  removalStatus: 'not_started' | 'pending' | 'completed' | 'rejected' | 'escalated';
  difficulty: 'easy' | 'medium' | 'hard' | 'impossible';
  priority: number;
  notes?: string;
}

export interface CoverageReport {
  totalChannels: number;
  foundChannels: number;
  removalRequested: number;
  removalCompleted: number;
  coveragePercentage: number;
  criticalGaps: string[];
  nextActions: string[];
}

export class ThreadCoverageMatrix {
  private channels: Map<string, DataChannel> = new Map();
  private channelTypes = [
    { id: 'google', name: 'Google Search', type: 'search_engine' as const, difficulty: 'hard' as const },
    { id: 'bing', name: 'Bing Search', type: 'search_engine' as const, difficulty: 'hard' as const },
    { id: 'duckduckgo', name: 'DuckDuckGo', type: 'search_engine' as const, difficulty: 'hard' as const },
    { id: 'facebook', name: 'Facebook', type: 'social_media' as const, difficulty: 'medium' as const },
    { id: 'linkedin', name: 'LinkedIn', type: 'social_media' as const, difficulty: 'easy' as const },
    { id: 'twitter', name: 'X/Twitter', type: 'social_media' as const, difficulty: 'easy' as const },
    { id: 'instagram', name: 'Instagram', type: 'social_media' as const, difficulty: 'easy' as const },
    { id: 'acxiom', name: 'Acxiom', type: 'data_broker' as const, difficulty: 'easy' as const },
    { id: 'experian', name: 'Experian', type: 'data_broker' as const, difficulty: 'easy' as const },
    { id: 'lexisnexis', name: 'LexisNexis', type: 'data_broker' as const, difficulty: 'hard' as const },
    { id: 'spokeo', name: 'Spokeo', type: 'people_search' as const, difficulty: 'medium' as const },
    { id: 'whitepages', name: 'Whitepages', type: 'people_search' as const, difficulty: 'easy' as const },
    { id: 'truthfinder', name: 'TruthFinder', type: 'background_check' as const, difficulty: 'medium' as const },
    { id: 'court', name: 'Court Records', type: 'court_record' as const, difficulty: 'hard' as const },
    { id: 'property', name: 'Property Records', type: 'government' as const, difficulty: 'hard' as const },
  ];

  /**
   * Initialize all known channels
   */
  initializeChannels(): void {
    for (const channel of this.channelTypes) {
      this.channels.set(channel.id, {
        id: channel.id,
        name: channel.name,
        type: channel.type,
        found: false,
        removalRequested: false,
        removalStatus: 'not_started',
        difficulty: channel.difficulty,
        priority: this.calculatePriority(channel.difficulty, channel.type)
      });
    }
  }

  /**
   * Mark a channel as found
   */
  markFound(channelId: string): void {
    const channel = this.channels.get(channelId);
    if (channel) {
      channel.found = true;
      channel.foundDate = new Date();
    }
  }

  /**
   * Mark removal as requested
   */
  markRemovalRequested(channelId: string): void {
    const channel = this.channels.get(channelId);
    if (channel) {
      channel.removalRequested = true;
      channel.removalDate = new Date();
      channel.removalStatus = 'pending';
    }
  }

  /**
   * Mark removal as completed
   */
  markRemovalCompleted(channelId: string): void {
    const channel = this.channels.get(channelId);
    if (channel) {
      channel.removalStatus = 'completed';
    }
  }

  /**
   * Calculate priority for a channel
   */
  private calculatePriority(difficulty: string, type: string): number {
    const difficultyScore = { 'easy': 3, 'medium': 2, 'hard': 1 };
    const typeScore: Record<string, number> = {
      'financial': 4,
      'background_check': 3,
      'data_broker': 3,
      'people_search': 2,
      'social_media': 2,
      'search_engine': 1,
      'government': 1,
      'court_record': 1,
    };
    return (difficultyScore[difficulty as keyof typeof difficultyScore] || 1) * (typeScore[type] || 1);
  }

  /**
   * Generate coverage report
   */
  generateCoverageReport(): CoverageReport {
    const channels = Array.from(this.channels.values());
    const foundChannels = channels.filter(c => c.found);
    const requestedChannels = channels.filter(c => c.removalRequested);
    const completedChannels = channels.filter(c => c.removalStatus === 'completed');
    
    const criticalGaps = foundChannels
      .filter(c => c.removalStatus !== 'completed')
      .map(c => `${c.name} - removal ${c.removalStatus}`);
    
    return {
      totalChannels: channels.length,
      foundChannels: foundChannels.length,
      removalRequested: requestedChannels.length,
      removalCompleted: completedChannels.length,
      coveragePercentage: channels.length > 0 
        ? Math.round((completedChannels.length / foundChannels.length) * 100) || 0 
        : 0,
      criticalGaps,
      nextActions: this.generateNextActions(channels)
    };
  }

  /**
   * Generate next actions based on current state
   */
  private generateNextActions(channels: DataChannel[]): string[] {
    const actions: string[] = [];
    
    const unfound = channels.filter(c => !c.found && c.priority > 2);
    if (unfound.length > 0) {
      actions.push(`Search for ${unfound.length} high-priority channels not yet discovered`);
    }
    
    const pending = channels.filter(c => c.removalStatus === 'pending');
    if (pending.length > 0) {
      actions.push(`Follow up on ${pending.length} pending removal requests`);
    }
    
    const highPriorityNotStarted = channels.filter(c => c.found && !c.removalRequested && c.priority > 3);
    if (highPriorityNotStarted.length > 0) {
      actions.push(`Request removal from ${highPriorityNotStarted.length} high-priority channels`);
    }
    
    return actions;
  }

  /**
   * Get all channels
   */
  getAllChannels(): DataChannel[] {
    return Array.from(this.channels.values());
  }

  /**
   * Get channels by type
   */
  getChannelsByType(type: DataChannel['type']): DataChannel[] {
    return Array.from(this.channels.values()).filter(c => c.type === type);
  }

  /**
   * Export to JSON
   */
  exportToJSON(): string {
    return JSON.stringify({
      channels: this.getAllChannels(),
      report: this.generateCoverageReport(),
      exportedAt: new Date().toISOString()
    }, null, 2);
  }
}

export default ThreadCoverageMatrix;
