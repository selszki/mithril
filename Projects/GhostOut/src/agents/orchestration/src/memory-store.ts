/**
 * Persistent Memory Store
 * Stores agent context, findings, and learning
 */
import { v4 as uuidv4 } from 'uuid';

export interface MemoryEntry {
  id: string;
  key: string;
  value: unknown;
  category: 'finding' | 'action' | 'context' | 'learning' | 'preference';
  tags: string[];
  confidence?: number;
  source?: string;
  createdAt: Date;
  updatedAt: Date;
  expiresAt?: Date;
  metadata?: Record<string, unknown>;
}

export interface MemoryQuery {
  key?: string;
  category?: MemoryEntry['category'];
  tags?: string[];
  since?: Date;
  until?: Date;
  limit?: number;
  offset?: number;
}

export interface MemoryStats {
  total: number;
  byCategory: Record<string, number>;
  byTag: Record<string, number>;
  oldestEntry?: Date;
  newestEntry?: Date;
}

export class MemoryStore {
  private store: Map<string, MemoryEntry> = new Map();
  private index: Map<string, Set<string>> = new Map(); // category -> entry IDs

  constructor() {
    // Initialize indices
    this.index.set('finding', new Set());
    this.index.set('action', new Set());
    this.index.set('context', new Set());
    this.index.set('learning', new Set());
    this.index.set('preference', new Set());
  }

  /**
   * Store a value in memory
   */
  set(params: {
    key: string;
    value: unknown;
    category: MemoryEntry['category'];
    tags?: string[];
    confidence?: number;
    source?: string;
    expiresIn?: number; // ms
    metadata?: Record<string, unknown>;
  }): MemoryEntry {
    const now = new Date();
    const id = uuidv4();
    
    const entry: MemoryEntry = {
      id,
      key: params.key,
      value: params.value,
      category: params.category,
      tags: params.tags || [],
      confidence: params.confidence,
      source: params.source,
      createdAt: now,
      updatedAt: now,
      expiresAt: params.expiresIn ? new Date(now.getTime() + params.expiresIn) : undefined,
      metadata: params.metadata,
    };

    this.store.set(id, entry);
    this.index.get(params.category)?.add(id);

    return entry;
  }

  /**
   * Get a value from memory by key
   */
  get<T>(key: string): T | undefined {
    for (const entry of this.store.values()) {
      if (entry.key === key && !this.isExpired(entry)) {
        return entry.value as T;
      }
    }
    return undefined;
  }

  /**
   * Get a specific entry by ID
   */
  getById(id: string): MemoryEntry | undefined {
    const entry = this.store.get(id);
    if (entry && !this.isExpired(entry)) {
      return entry;
    }
    return undefined;
  }

  /**
   * Query memory entries
   */
  query(query: MemoryQuery): MemoryEntry[] {
    let results = Array.from(this.store.values());

    // Filter by category
    if (query.category) {
      results = results.filter(r => r.category === query.category);
    }

    // Filter by tags
    if (query.tags && query.tags.length > 0) {
      results = results.filter(r => 
        query.tags!.some(tag => r.tags.includes(tag))
      );
    }

    // Filter by key
    if (query.key) {
      results = results.filter(r => r.key.includes(query.key!));
    }

    // Filter by date range
    if (query.since) {
      results = results.filter(r => r.createdAt >= query.since!);
    }
    if (query.until) {
      results = results.filter(r => r.createdAt <= query.until!);
    }

    // Filter expired
    results = results.filter(r => !this.isExpired(r));

    // Sort by createdAt desc
    results.sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime());

    // Pagination
    if (query.offset) {
      results = results.slice(query.offset);
    }
    if (query.limit) {
      results = results.slice(0, query.limit);
    }

    return results;
  }

  /**
   * Update an existing entry
   */
  update(id: string, updates: Partial<MemoryEntry>): MemoryEntry | undefined {
    const entry = this.store.get(id);
    if (!entry) return undefined;

    const updated: MemoryEntry = {
      ...entry,
      ...updates,
      id: entry.id, // Don't allow ID change
      createdAt: entry.createdAt, // Don't allow creation date change
      updatedAt: new Date(),
    };

    this.store.set(id, updated);
    return updated;
  }

  /**
   * Delete an entry
   */
  delete(id: string): boolean {
    const entry = this.store.get(id);
    if (!entry) return false;

    this.index.get(entry.category)?.delete(id);
    return this.store.delete(id);
  }

  /**
   * Delete expired entries
   */
  cleanup(): number {
    let cleaned = 0;
    for (const [id, entry] of this.store.entries()) {
      if (this.isExpired(entry)) {
        this.index.get(entry.category)?.delete(id);
        this.store.delete(id);
        cleaned++;
      }
    }
    return cleaned;
  }

  /**
   * Get memory statistics
   */
  stats(): MemoryStats {
    const entries = Array.from(this.store.values()).filter(r => !this.isExpired(r));
    
    const byCategory: Record<string, number> = {};
    const byTag: Record<string, number> = {};

    let oldestEntry: Date | undefined;
    let newestEntry: Date | undefined;

    for (const entry of entries) {
      byCategory[entry.category] = (byCategory[entry.category] || 0) + 1;
      
      for (const tag of entry.tags) {
        byTag[tag] = (byTag[tag] || 0) + 1;
      }

      if (!oldestEntry || entry.createdAt < oldestEntry) {
        oldestEntry = entry.createdAt;
      }
      if (!newestEntry || entry.createdAt > newestEntry) {
        newestEntry = entry.createdAt;
      }
    }

    return {
      total: entries.length,
      byCategory,
      byTag,
      oldestEntry,
      newestEntry,
    };
  }

  /**
   * Learn from an action outcome
   */
  learn(params: {
    action: string;
    outcome: 'success' | 'failure';
    context: Record<string, unknown>;
    result?: unknown;
  }): MemoryEntry {
    return this.set({
      key: `learn:${params.action}`,
      value: {
        action: params.action,
        outcome: params.outcome,
        context: params.context,
        result: params.result,
      },
      category: 'learning',
      tags: [params.action, params.outcome],
      confidence: params.outcome === 'success' ? 0.9 : 0.3,
      expiresIn: 30 * 24 * 60 * 60 * 1000, // 30 days
    });
  }

  /**
   * Store finding
   */
  storeFinding(params: {
    type: string;
    source: string;
    data: unknown;
    confidence: number;
    tags?: string[];
  }): MemoryEntry {
    return this.set({
      key: `finding:${params.source}:${params.type}`,
      value: params.data,
      category: 'finding',
      tags: params.tags || [params.type, params.source],
      confidence: params.confidence,
      source: params.source,
    });
  }

  /**
   * Store context
   */
  storeContext(key: string, value: unknown, tags?: string[]): MemoryEntry {
    return this.set({
      key: `context:${key}`,
      value,
      category: 'context',
      tags,
    });
  }

  /**
   * Get recent findings
   */
  getRecentFindings(limit = 10): MemoryEntry[] {
    return this.query({ category: 'finding', limit });
  }

  /**
   * Get learnings for an action
   */
  getLearnings(action: string): MemoryEntry[] {
    return this.query({ key: `learn:${action}`, category: 'learning' });
  }

  /**
   * Export memory to JSON
   */
  export(): string {
    return JSON.stringify({
      entries: Array.from(this.store.values()),
      exportedAt: new Date().toISOString(),
    });
  }

  /**
   * Import memory from JSON
   */
  import(data: string): number {
    const parsed = JSON.parse(data);
    let imported = 0;
    
    for (const entry of parsed.entries) {
      entry.createdAt = new Date(entry.createdAt);
      entry.updatedAt = new Date(entry.updatedAt);
      if (entry.expiresAt) {
        entry.expiresAt = new Date(entry.expiresAt);
      }
      
      this.store.set(entry.id, entry);
      this.index.get(entry.category)?.add(entry.id);
      imported++;
    }
    
    return imported;
  }

  /**
   * Check if entry is expired
   */
  private isExpired(entry: MemoryEntry): boolean {
    if (!entry.expiresAt) return false;
    return new Date() > entry.expiresAt;
  }
}

export const memoryStore = new MemoryStore();
