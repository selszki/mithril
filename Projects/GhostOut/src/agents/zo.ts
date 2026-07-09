/**
 * Privacy Guardian Agent (zo.ts)
 * Main agent entry point integrating all modules
 */
import { PrivacyOrchestrator, MemoryStore, AIAnalyzer, TaskScheduler, ReportGenerator } from './orchestration/src/index';
import type { PrivacyProfile, DiscoveryResult, RemovalRequest } from './orchestration/src/types';

export interface AgentConfig {
  profile: PrivacyProfile;
  orchestrator?: PrivacyOrchestrator;
  memory?: MemoryStore;
  ai?: AIAnalyzer;
  scheduler?: TaskScheduler;
  reporter?: ReportGenerator;
  apiKey?: string;
}

export class PrivacyGuardianAgent {
  private config: AgentConfig;
  private orchestrator: PrivacyOrchestrator;
  private memory: MemoryStore;
  private ai: AIAnalyzer;
  private scheduler: TaskScheduler;
  private reporter: ReportGenerator;
  private initialized = false;

  constructor(config: AgentConfig) {
    this.config = config;
    this.orchestrator = config.orchestrator || new PrivacyOrchestrator();
    this.memory = config.memory || new MemoryStore();
    this.ai = config.ai || new AIAnalyzer({ apiKey: config.apiKey });
    this.scheduler = config.scheduler || new TaskScheduler();
    this.reporter = config.reporter || new ReportGenerator();
  }

  /**
   * Initialize the agent
   */
  async initialize(): Promise<void> {
    if (this.initialized) return;
    
    console.log('[Agent] Initializing Privacy Guardian Agent...');
    
    // Set up memory context from profile
    this.memory.storeContext('profile', this.config.profile, ['profile', 'user']);
    
    // Set up default schedules
    this.scheduler.startDefaultSchedules();
    
    // Register task handlers
    this.scheduler.onTask('scan', async (task) => {
      await this.runScan(task.config?.scanType || 'quick');
    });
    
    this.scheduler.onTask('followup', async () => {
      await this.checkPendingRemovals();
    });
    
    this.scheduler.onTask('report', async () => {
      await this.generateWeeklyReport();
    });
    
    this.initialized = true;
    console.log('[Agent] Initialization complete');
  }

  /**
   * Run a privacy scan
   */
  async scan(type: 'full' | 'quick' | 'targeted' | 'continuous' = 'quick'): Promise<unknown> {
    console.log(`[Agent] Starting ${type} scan...`);
    
    const context = await this.orchestrator.startScan({
      profile: this.config.profile,
      scanType: type,
    });
    
    // Store findings in memory
    for (const finding of context.findings) {
      this.memory.storeFinding({
        type: finding.type,
        source: finding.source,
        data: finding.data,
        confidence: finding.confidence,
      });
    }
    
    console.log(`[Agent] Scan complete: ${context.findings.length} findings`);
    return context;
  }

  /**
   * Check pending removals and follow up
   */
  async checkPendingRemovals(): Promise<void> {
    console.log('[Agent] Checking pending removals...');
    // Implementation would check pending requests and send follow-ups
  }

  /**
   * Generate weekly report
   */
  async generateWeeklyReport(): Promise<unknown> {
    console.log('[Agent] Generating weekly report...');
    
    const report = this.reporter.generateExecutive({
      privacyScore: 75,
      riskLevel: 'medium',
      keyMetrics: {
        totalFindings: 50,
        completedRemovals: 30,
        pendingRemovals: 15,
      },
      topFindings: [],
      topRecommendations: [
        'Continue monitoring new data broker registrations',
        'Verify removal of sensitive personal information',
      ],
    });
    
    return report;
  }

  /**
   * Generate privacy score using AI
   */
  async calculatePrivacyScore(): Promise<number> {
    const recentFindings = this.memory.getRecentFindings(50);
    
    const result = await this.ai.generatePrivacyScore({
      profile: this.config.profile,
      findings: recentFindings.map(f => f.value),
      removalsCompleted: 30,
      removalsPending: 15,
    });
    
    return result.score;
  }

  /**
   * Get agent status
   */
  getStatus(): {
    initialized: boolean;
    memoryStats: unknown;
    schedulerStats: unknown;
    recentFindings: number;
  } {
    return {
      initialized: this.initialized,
      memoryStats: this.memory.stats(),
      schedulerStats: this.scheduler.getStats(),
      recentFindings: this.memory.getRecentFindings().length,
    };
  }

  /**
   * Handle natural language command
   */
  async handleCommand(command: string): Promise<string> {
    const lower = command.toLowerCase();
    
    if (lower.includes('scan') || lower.includes('check')) {
      const type = lower.includes('full') ? 'full' : 'quick';
      await this.scan(type);
      return `Completed ${type} scan. Found ${this.memory.getRecentFindings().length} total findings.`;
    }
    
    if (lower.includes('report')) {
      const report = await this.generateWeeklyReport();
      return `Report generated: Privacy Score ${(report as any).data?.summary?.privacyScore || 75}/100`;
    }
    
    if (lower.includes('score')) {
      const score = await this.calculatePrivacyScore();
      return `Your current privacy score is ${score}/100`;
    }
    
    if (lower.includes('status')) {
      const status = this.getStatus();
      return `Agent Status: ${status.initialized ? 'Active' : 'Inactive'}. ${status.recentFindings} findings stored.`;
    }
    
    return 'I can help you: run scans, generate reports, check your privacy score, or view status.';
  }
}

// Export singleton instance
export const agent = new PrivacyGuardianAgent({
  profile: {} as PrivacyProfile,
});

