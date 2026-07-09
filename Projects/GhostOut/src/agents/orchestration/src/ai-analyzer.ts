/**
 * AI Analyzer - GPT-4 Integration
 * Intelligent analysis and decision making
 */
import { v4 as uuidv4 } from 'uuid';

export interface AnalysisRequest {
  type: 'classify' | 'prioritize' | 'suggest' | 'summarize' | 'decide';
  context: Record<string, unknown>;
  data: unknown;
  options?: Record<string, unknown>;
}

export interface AnalysisResult {
  id: string;
  request: AnalysisRequest;
  response: string;
  confidence: number;
  suggestions?: string[];
  action?: string;
  metadata?: Record<string, unknown>;
  createdAt: Date;
  duration: number;
}

export interface PriorityItem {
  id: string;
  item: unknown;
  priority: 'critical' | 'high' | 'medium' | 'low';
  score: number;
  reason: string;
}

export interface Classification {
  category: string;
  subcategory?: string;
  labels: string[];
  confidence: number;
}

export class AIAnalyzer {
  private apiKey: string;
  private endpoint: string;
  private model: string;
  private cache: Map<string, AnalysisResult> = new Map();
  private requestCount = 0;
  private costEstimate = 0;

  constructor(params?: {
    apiKey?: string;
    endpoint?: string;
    model?: string;
  }) {
    this.apiKey = params?.apiKey || process.env.OPENAI_API_KEY || '';
    this.endpoint = params?.endpoint || 'https://api.openai.com/v1/chat/completions';
    this.model = params?.model || 'gpt-4';
  }

  /**
   * Analyze and classify data
   */
  async classify(params: {
    data: unknown;
    categories: string[];
    context?: Record<string, unknown>;
  }): Promise<Classification> {
    const prompt = `Classify the following data into ONE of these categories: ${params.categories.join(', ')}.

Data: ${JSON.stringify(params.data, null, 2)}
Context: ${JSON.stringify(params.context || {}, null, 2)}

Respond with JSON: { "category": "...", "confidence": 0.0-1.0, "labels": [...] }`;

    const response = await this.complete(prompt);
    
    try {
      const parsed = JSON.parse(response);
      return {
        category: parsed.category || 'unknown',
        subcategory: parsed.subcategory,
        labels: parsed.labels || [],
        confidence: parsed.confidence || 0.5,
      };
    } catch {
      return {
        category: 'unknown',
        labels: [],
        confidence: 0,
      };
    }
  }

  /**
   * Prioritize items based on context
   */
  async prioritize(params: {
    items: unknown[];
    criteria: Record<string, unknown>;
    context: Record<string, unknown>;
  }): Promise<PriorityItem[]> {
    const itemsJson = params.items.map((item, i) => `${i + 1}. ${JSON.stringify(item)}`).join('\n');
    
    const prompt = `Prioritize these items for privacy protection. Rate as critical/high/medium/low.

Items:
${itemsJson}

Criteria: ${JSON.stringify(params.criteria, null, 2)}
User Context: ${JSON.stringify(params.context, null, 2)}

Respond with JSON array:
[{ "id": "0", "priority": "high", "score": 0-100, "reason": "..." }]`;

    const response = await this.complete(prompt);
    
    try {
      return JSON.parse(response);
    } catch {
      return params.items.map((item, i) => ({
        id: String(i),
        item,
        priority: 'medium' as const,
        score: 50,
        reason: 'Unable to analyze',
      }));
    }
  }

  /**
   * Suggest next actions
   */
  async suggest(params: {
    context: Record<string, unknown>;
    history?: string[];
    goals?: string[];
  }): Promise<string[]> {
    const prompt = `Based on the context and goals, suggest the next 3-5 actions.

Context: ${JSON.stringify(params.context, null, 2)}
History: ${params.history?.join('\n') || 'No history'}
Goals: ${params.goals?.join('\n') || 'Privacy protection'}

Respond with JSON: { "suggestions": [...], "reasoning": "..." }`;

    const response = await this.complete(prompt);
    
    try {
      const parsed = JSON.parse(response);
      return parsed.suggestions || [];
    } catch {
      return ['Continue monitoring', 'Generate report'];
    }
  }

  /**
   * Summarize findings
   */
  async summarize(params: {
    findings: unknown[];
    context: Record<string, unknown>;
    maxLength?: number;
  }): Promise<string> {
    const findingsJson = JSON.stringify(params.findings, null, 2).slice(0, 4000);
    
    const prompt = `Summarize these privacy findings in ${params.maxLength || 500} characters or less.

Context: ${JSON.stringify(params.context, null, 2)}
Findings: ${findingsJson}

Provide a clear, actionable summary.`;

    return await this.complete(prompt);
  }

  /**
   * Make a decision based on options
   */
  async decide(params: {
    options: Array<{ id: string; description: string; pros?: string[]; cons?: string[] }>;
    criteria: Record<string, number>; // criterion -> weight
    context: Record<string, unknown>;
  }): Promise<{ decision: string; reasoning: string; confidence: number }> {
    const optionsJson = params.options.map(o => 
      `- ${o.id}: ${o.description} (pros: ${o.pros?.join(', ')}, cons: ${o.cons?.join(', ')})`
    ).join('\n');

    const prompt = `Choose the best option and explain why.

Options:
${optionsJson}

Criteria weights: ${JSON.stringify(params.criteria, null, 2)}
Context: ${JSON.stringify(params.context, null, 2)}

Respond with JSON: { "decision": "id", "reasoning": "...", "confidence": 0.0-1.0 }`;

    const response = await this.complete(prompt);
    
    try {
      return JSON.parse(response);
    } catch {
      return {
        decision: params.options[0]?.id || '',
        reasoning: 'Unable to analyze',
        confidence: 0,
      };
    }
  }

  /**
   * Analyze broker response
   */
  async analyzeBrokerResponse(params: {
    response: string;
    requestType: string;
    jurisdiction: string;
  }): Promise<{
    outcome: 'success' | 'failure' | 'pending' | 'needs_action';
    interpretation: string;
    requiredActions?: string[];
  }> {
    const prompt = `Analyze this data broker's response to an opt-out request.

Request Type: ${params.requestType}
Jurisdiction: ${params.jurisdiction}
Response: ${params.response}

Determine:
1. Did they comply (success/failure/pending/needs_action)?
2. What does the response mean?
3. Any required follow-up actions?

Respond with JSON: { "outcome": "...", "interpretation": "...", "requiredActions": [...] }`;

    const response = await this.complete(prompt);
    
    try {
      return JSON.parse(response);
    } catch {
      return {
        outcome: 'pending',
        interpretation: 'Unable to parse response',
      };
    }
  }

  /**
   * Generate privacy score
   */
  async generatePrivacyScore(params: {
    profile: Record<string, unknown>;
    findings: unknown[];
    removalsCompleted: number;
    removalsPending: number;
  }): Promise<{
    score: number; // 0-100
    grade: 'A' | 'B' | 'C' | 'D' | 'F';
    factors: Record<string, number>;
    recommendations: string[];
  }> {
    const prompt = `Calculate a privacy score (0-100) with grade (A-F) for this profile.

Profile: ${JSON.stringify(params.profile, null, 2)}
Findings: ${JSON.stringify(params.findings, null, 2)}
Removals Completed: ${params.removalsCompleted}
Removals Pending: ${params.removalsPending}

Respond with JSON: { "score": 0-100, "grade": "A-F", "factors": {...}, "recommendations": [...] }`;

    const response = await this.complete(prompt);
    
    try {
      return JSON.parse(response);
    } catch {
      return {
        score: 50,
        grade: 'C',
        factors: {},
        recommendations: ['Continue monitoring'],
      };
    }
  }

  /**
   * Generic completion
   */
  async complete(prompt: string, options?: {
    temperature?: number;
    maxTokens?: number;
  }): Promise<string> {
    const cacheKey = `${prompt.slice(0, 100)}:${options?.temperature || 0.7}`;
    
    if (this.cache.has(cacheKey)) {
      return this.cache.get(cacheKey)!;
    }

    if (!this.apiKey) {
      return this.mockComplete(prompt);
    }

    try {
      const response = await fetch(this.endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${this.apiKey}`,
        },
        body: JSON.stringify({
          model: this.model,
          messages: [{ role: 'user', content: prompt }],
          temperature: options?.temperature || 0.7,
          max_tokens: options?.maxTokens || 1000,
        }),
      });

      const data = await response.json();
      const content = data.choices?.[0]?.message?.content || '';
      
      // Update stats
      this.requestCount++;
      this.costEstimate += (data.usage?.total_tokens || 0) * 0.00003; // Rough estimate

      // Cache result
      this.cache.set(cacheKey, content);

      return content;
    } catch (error) {
      console.error('AI Analyzer error:', error);
      return this.mockComplete(prompt);
    }
  }

  /**
   * Mock completion for when API is not available
   */
  private mockComplete(prompt: string): string {
    if (prompt.includes('classify')) {
      return JSON.stringify({ category: 'medium', confidence: 0.6, labels: ['general'] });
    }
    if (prompt.includes('prioritize')) {
      return JSON.stringify([{ id: '0', priority: 'medium', score: 50, reason: 'Default priority' }]);
    }
    if (prompt.includes('suggest')) {
      return JSON.stringify({ suggestions: ['Continue monitoring'], reasoning: 'Default' });
    }
    return 'Analysis complete.';
  }

  /**
   * Get usage statistics
   */
  getStats(): { requestCount: number; costEstimate: number; cacheSize: number } {
    return {
      requestCount: this.requestCount,
      costEstimate: this.costEstimate,
      cacheSize: this.cache.size,
    };
  }

  /**
   * Clear cache
   */
  clearCache(): void {
    this.cache.clear();
  }
}

export const aiAnalyzer = new AIAnalyzer();
