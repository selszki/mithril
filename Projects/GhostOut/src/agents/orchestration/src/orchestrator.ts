/**
 * Privacy Guardian Orchestrator
 * Coordinates all discovery and removal tools
 */
import { v4 as uuidv4 } from 'uuid';
import type { PrivacyProfile, DiscoveryResult, RemovalRequest } from '../types';

export type ScanType = 'full' | 'quick' | 'targeted' | 'continuous';
export type ScanPhase = 'discovery' | 'analysis' | 'removal' | 'verification' | 'reporting';
export type ScanStatus = 'pending' | 'running' | 'paused' | 'completed' | 'failed';

export interface ScanContext {
  scanId: string;
  profile: PrivacyProfile;
  scanType: ScanType;
  status: ScanStatus;
  currentPhase: ScanPhase;
  progress: number;
  findings: DiscoveryResult[];
  removalRequests: RemovalRequest[];
  errors: string[];
  startedAt: Date;
  updatedAt: Date;
  completedAt?: Date;
  metadata?: Record<string, unknown>;
}

export interface ToolResult {
  tool: string;
  success: boolean;
  results: unknown[];
  errors: string[];
  duration: number;
  cached: boolean;
}

export interface PhaseResult {
  phase: ScanPhase;
  success: boolean;
  toolResults: ToolResult[];
  summary: string;
  duration: number;
}

export class PrivacyOrchestrator {
  private context: ScanContext | null = null;
  private tools: Map<string, unknown> = new Map();
  private memory: Map<string, unknown> = new Map();
  private eventHandlers: Map<string, Function[]> = new Map();

  constructor() {
    this.registerDefaultTools();
  }

  /**
   * Register a tool with the orchestrator
   */
  registerTool(name: string, tool: unknown): void {
    this.tools.set(name, tool);
  }

  /**
   * Register default discovery and removal tools
   */
  private registerDefaultTools(): void {
    // Discovery Tools (A-J)
    // Tools are loaded dynamically from data-discovery module
  }

  /**
   * Start a new privacy scan
   */
  async startScan(params: {
    profile: PrivacyProfile;
    scanType: ScanType;
    phases?: ScanPhase[];
  }): Promise<ScanContext> {
    const scanId = uuidv4();
    
    this.context = {
      scanId,
      profile: params.profile,
      scanType: params.scanType,
      status: 'running',
      currentPhase: 'discovery',
      progress: 0,
      findings: [],
      removalRequests: [],
      errors: [],
      startedAt: new Date(),
      updatedAt: new Date(),
    };

    this.emit('scan:started', this.context);

    try {
      const phases = params.phases || this.getDefaultPhases(params.scanType);
      
      for (let i = 0; i < phases.length; i++) {
        const phase = phases[i];
        this.context.currentPhase = phase;
        this.context.updatedAt = new Date();
        
        this.emit('phase:started', { scanId, phase, progress: this.context.progress });
        
        const phaseResult = await this.executePhase(phase);
        
        if (!phaseResult.success) {
          this.context.errors.push(`Phase ${phase} failed: ${phaseResult.summary}`);
        }
        
        this.context.progress = Math.round(((i + 1) / phases.length) * 100);
        this.context.updatedAt = new Date();
        
        this.emit('phase:completed', { scanId, phase, result: phaseResult, progress: this.context.progress });
      }

      this.context.status = 'completed';
      this.context.completedAt = new Date();
      this.emit('scan:completed', this.context);
    } catch (error) {
      this.context.status = 'failed';
      this.context.errors.push(error instanceof Error ? error.message : 'Unknown error');
      this.emit('scan:failed', { scanId, error });
    }

    return this.context;
  }

  /**
   * Get default phases for a scan type
   */
  private getDefaultPhases(scanType: ScanType): ScanPhase[] {
    switch (scanType) {
      case 'full':
        return ['discovery', 'analysis', 'removal', 'verification', 'reporting'];
      case 'quick':
        return ['discovery', 'removal'];
      case 'targeted':
        return ['discovery', 'analysis', 'removal'];
      case 'continuous':
        return ['discovery', 'analysis', 'removal', 'verification'];
      default:
        return ['discovery', 'removal'];
    }
  }

  /**
   * Execute a single phase
   */
  private async executePhase(phase: ScanPhase): Promise<PhaseResult> {
    const startTime = Date.now();
    const toolResults: ToolResult[] = [];
    let success = true;
    let summary = '';

    try {
      switch (phase) {
        case 'discovery':
          const discoveryResults = await this.executeDiscovery();
          toolResults.push(...discoveryResults);
          summary = `Discovered ${discoveryResults.reduce((acc, r) => acc + r.results.length, 0)} items`;
          break;

        case 'analysis':
          const analysisResults = await this.executeAnalysis();
          toolResults.push(...analysisResults);
          summary = `Analyzed ${analysisResults.length} findings`;
          break;

        case 'removal':
          const removalResults = await this.executeRemoval();
          toolResults.push(...removalResults);
          summary = `Created ${removalResults.length} removal requests`;
          break;

        case 'verification':
          const verifyResults = await this.executeVerification();
          toolResults.push(...verifyResults);
          summary = `Verified ${verifyResults.length} removals`;
          break;

        case 'reporting':
          const report = await this.generateReport();
          toolResults.push({
            tool: 'reporter',
            success: true,
            results: [report],
            errors: [],
            duration: Date.now() - startTime,
            cached: false,
          });
          summary = 'Report generated';
          break;
      }
    } catch (error) {
      success = false;
      summary = error instanceof Error ? error.message : 'Phase execution failed';
    }

    return {
      phase,
      success,
      toolResults,
      summary,
      duration: Date.now() - startTime,
    };
  }

  /**
   * Execute discovery phase
   */
  private async executeDiscovery(): Promise<ToolResult[]> {
    const results: ToolResult[] = [];
    
    // Execute discovery tools based on profile
    const discoveryTools = [
      'people-search-scanner',
      'breach-monitor',
      'ocr-engine',
      'image-reverse-search',
      'social-media-discovery',
      'domain-discovery',
      'government-records',
      'data-broker-scanner',
      'leak-search',
    ];

    for (const toolName of discoveryTools) {
      const tool = this.tools.get(toolName);
      if (!tool) continue;

      const startTime = Date.now();
      try {
        // Execute tool with profile context
        const toolResult = await (tool as Function)(this.context?.profile);
        results.push({
          tool: toolName,
          success: true,
          results: Array.isArray(toolResult) ? toolResult : [toolResult],
          errors: [],
          duration: Date.now() - startTime,
          cached: false,
        });
      } catch (error) {
        results.push({
          tool: toolName,
          success: false,
          results: [],
          errors: [error instanceof Error ? error.message : 'Tool failed'],
          duration: Date.now() - startTime,
          cached: false,
        });
      }
    }

    return results;
  }

  /**
   * Execute analysis phase
   */
  private async executeAnalysis(): Promise<ToolResult[]> {
    const results: ToolResult[] = [];
    
    // Run thread coverage matrix
    const threadMatrix = this.tools.get('thread-coverage-matrix');
    if (threadMatrix) {
      const startTime = Date.now();
      try {
        const matrix = await (threadMatrix as Function)(this.context?.findings || []);
        results.push({
          tool: 'thread-coverage-matrix',
          success: true,
          results: [matrix],
          errors: [],
          duration: Date.now() - startTime,
          cached: false,
        });
      } catch (error) {
        results.push({
          tool: 'thread-coverage-matrix',
          success: false,
          results: [],
          errors: [error instanceof Error ? error.message : 'Analysis failed'],
          duration: Date.now() - startTime,
          cached: false,
        });
      }
    }

    return results;
  }

  /**
   * Execute removal phase
   */
  private async executeRemoval(): Promise<ToolResult[]> {
    const results: ToolResult[] = [];
    
    // Generate and send removal requests
    const requestGenerator = this.tools.get('request-generator');
    if (requestGenerator) {
      const startTime = Date.now();
      try {
        const requests = await (requestGenerator as Function)(this.context?.findings || []);
        results.push({
          tool: 'request-generator',
          success: true,
          results: Array.isArray(requests) ? requests : [requests],
          errors: [],
          duration: Date.now() - startTime,
          cached: false,
        });
      } catch (error) {
        results.push({
          tool: 'request-generator',
          success: false,
          results: [],
          errors: [error instanceof Error ? error.message : 'Request generation failed'],
          duration: Date.now() - startTime,
          cached: false,
        });
      }
    }

    return results;
  }

  /**
   * Execute verification phase
   */
  private async executeVerification(): Promise<ToolResult[]> {
    const results: ToolResult[] = [];
    
    // Re-scan to verify removals
    const verificationService = this.tools.get('verification-service');
    if (verificationService) {
      const startTime = Date.now();
      try {
        const verified = await (verificationService as Function)(
          this.context?.removalRequests || []
        );
        results.push({
          tool: 'verification-service',
          success: true,
          results: [verified],
          errors: [],
          duration: Date.now() - startTime,
          cached: false,
        });
      } catch (error) {
        results.push({
          tool: 'verification-service',
          success: false,
          results: [],
          errors: [error instanceof Error ? error.message : 'Verification failed'],
          duration: Date.now() - startTime,
          cached: false,
        });
      }
    }

    return results;
  }

  /**
   * Generate final report
   */
  private async generateReport(): Promise<unknown> {
    return {
      scanId: this.context?.scanId,
      summary: {
        totalFindings: this.context?.findings.length || 0,
        totalRemovals: this.context?.removalRequests.length || 0,
        completedRemovals: this.context?.removalRequests.filter(r => r.status === 'completed').length || 0,
        pendingRemovals: this.context?.removalRequests.filter(r => r.status === 'pending').length || 0,
        failedRemovals: this.context?.removalRequests.filter(r => r.status === 'rejected').length || 0,
      },
      duration: this.context?.completedAt && this.context?.startedAt 
        ? this.context.completedAt.getTime() - this.context.startedAt.getTime()
        : 0,
      generatedAt: new Date().toISOString(),
    };
  }

  /**
   * Get current scan status
   */
  getStatus(): ScanContext | null {
    return this.context;
  }

  /**
   * Pause current scan
   */
  pauseScan(): void {
    if (this.context && this.context.status === 'running') {
      this.context.status = 'paused';
      this.context.updatedAt = new Date();
      this.emit('scan:paused', this.context);
    }
  }

  /**
   * Resume paused scan
   */
  async resumeScan(): Promise<void> {
    if (this.context && this.context.status === 'paused') {
      this.context.status = 'running';
      this.context.updatedAt = new Date();
      this.emit('scan:resumed', this.context);
    }
  }

  /**
   * Cancel current scan
   */
  cancelScan(): void {
    if (this.context) {
      this.context.status = 'failed';
      this.context.completedAt = new Date();
      this.emit('scan:cancelled', this.context);
    }
  }

  /**
   * Store data in memory
   */
  setMemory(key: string, value: unknown): void {
    this.memory.set(key, value);
  }

  /**
   * Retrieve data from memory
   */
  getMemory<T>(key: string): T | undefined {
    return this.memory.get(key) as T | undefined;
  }

  /**
   * Clear memory
   */
  clearMemory(): void {
    this.memory.clear();
  }

  /**
   * Subscribe to events
   */
  on(event: string, handler: Function): void {
    if (!this.eventHandlers.has(event)) {
      this.eventHandlers.set(event, []);
    }
    this.eventHandlers.get(event)?.push(handler);
  }

  /**
   * Unsubscribe from events
   */
  off(event: string, handler: Function): void {
    const handlers = this.eventHandlers.get(event);
    if (handlers) {
      const index = handlers.indexOf(handler);
      if (index > -1) {
        handlers.splice(index, 1);
      }
    }
  }

  /**
   * Emit an event
   */
  private emit(event: string, data: unknown): void {
    const handlers = this.eventHandlers.get(event);
    if (handlers) {
      handlers.forEach(handler => handler(data));
    }
  }
}

export const orchestrator = new PrivacyOrchestrator();
