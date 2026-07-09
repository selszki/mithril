/**
 * Report Generator
 * Creates comprehensive privacy reports
 */
import { v4 as uuidv4 } from 'uuid';

export type ReportType = 'summary' | 'detailed' | 'executive' | 'compliance' | 'breach' | 'custom';

export interface ReportConfig {
  type: ReportType;
  title?: string;
  dateRange?: { start: Date; end: Date };
  sections?: string[];
  format?: 'json' | 'html' | 'pdf' | 'markdown';
  includeCharts?: boolean;
  includeRecommendations?: boolean;
}

export interface ReportData {
  summary: {
    totalFindings: number;
    totalRemovals: number;
    completedRemovals: number;
    pendingRemovals: number;
    failedRemovals: number;
    privacyScore?: number;
  };
  findings: unknown[];
  removals: unknown[];
  breaches?: unknown[];
  timeline?: unknown[];
  charts?: Record<string, unknown>;
  recommendations?: string[];
  metadata: {
    generatedAt: Date;
    dateRange?: { start: string; end: string };
    userId?: string;
  };
}

export interface Report {
  id: string;
  type: ReportType;
  title: string;
  config: ReportConfig;
  data: ReportData;
  createdAt: Date;
}

export class ReportGenerator {
  private reports: Map<string, Report> = new Map();

  /**
   * Generate a privacy report
   */
  generate(config: ReportConfig, data: ReportData): Report {
    const report: Report = {
      id: uuidv4(),
      type: config.type,
      title: config.title || this.getDefaultTitle(config.type),
      config,
      data,
      createdAt: new Date(),
    };

    this.reports.set(report.id, report);
    return report;
  }

  /**
   * Generate summary report
   */
  generateSummary(params: {
    totalFindings: number;
    totalRemovals: number;
    completedRemovals: number;
    pendingRemovals: number;
    failedRemovals: number;
  }): Report {
    return this.generate({
      type: 'summary',
      sections: ['overview', 'findings', 'removals'],
    }, {
      summary: {
        totalFindings: params.totalFindings,
        totalRemovals: params.totalRemovals,
        completedRemovals: params.completedRemovals,
        pendingRemovals: params.pendingRemovals,
        failedRemovals: params.failedRemovals,
      },
      findings: [],
      removals: [],
      metadata: {
        generatedAt: new Date(),
      },
    });
  }

  /**
   * Generate executive report
   */
  generateExecutive(params: {
    privacyScore: number;
    riskLevel: 'low' | 'medium' | 'high' | 'critical';
    keyMetrics: Record<string, number>;
    topFindings: unknown[];
    topRecommendations: string[];
  }): Report {
    return this.generate({
      type: 'executive',
      title: 'Executive Privacy Report',
      includeCharts: true,
      includeRecommendations: true,
    }, {
      summary: {
        totalFindings: 0,
        totalRemovals: 0,
        completedRemovals: 0,
        pendingRemovals: 0,
        failedRemovals: 0,
        privacyScore: params.privacyScore,
      },
      findings: params.topFindings,
      removals: [],
      recommendations: params.topRecommendations,
      metadata: {
        generatedAt: new Date(),
      },
    });
  }

  /**
   * Generate compliance report
   */
  generateCompliance(params: {
    jurisdiction: string;
    requirements: Record<string, boolean>;
    completedActions: string[];
    pendingActions: string[];
    deadline?: Date;
  }): Report {
    return this.generate({
      type: 'compliance',
      title: `${params.jurisdiction} Compliance Report`,
      includeRecommendations: true,
    }, {
      summary: {
        totalFindings: 0,
        totalRemovals: 0,
        completedRemovals: 0,
        pendingRemovals: 0,
        failedRemovals: 0,
      },
      findings: [],
      removals: [],
      recommendations: params.pendingActions,
      metadata: {
        generatedAt: new Date(),
      },
    });
  }

  /**
   * Generate breach report
   */
  generateBreach(params: {
    breachName: string;
    breachDate: Date;
    affectedData: string[];
    exposedFields: string[];
    recommendations: string[];
    mitigationSteps: string[];
  }): Report {
    return this.generate({
      type: 'breach',
      title: `Breach Report: ${params.breachName}`,
      includeRecommendations: true,
    }, {
      summary: {
        totalFindings: params.affectedData.length,
        totalRemovals: 0,
        completedRemovals: 0,
        pendingRemovals: 0,
        failedRemovals: 0,
      },
      findings: [params],
      removals: [],
      recommendations: params.recommendations,
      metadata: {
        generatedAt: new Date(),
      },
    });
  }

  /**
   * Export report to different formats
   */
  export(report: Report, format: 'json' | 'html' | 'markdown'): string {
    switch (format) {
      case 'json':
        return JSON.stringify(report, null, 2);
      
      case 'html':
        return this.toHTML(report);
      
      case 'markdown':
        return this.toMarkdown(report);
      
      default:
        return JSON.stringify(report);
    }
  }

  /**
   * Convert report to HTML
   */
  private toHTML(report: Report): string {
    return `<!DOCTYPE html>
<html>
<head>
  <title>${report.title}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 800px; margin: 0 auto; padding: 20px; }
    h1 { color: #1a1a2e; }
    h2 { color: #16213e; border-bottom: 2px solid #e94560; }
    .metric { display: inline-block; padding: 10px 20px; margin: 5px; background: #f5f5f5; border-radius: 8px; }
    .score { font-size: 3em; color: #e94560; }
    .recommendation { background: #fff3cd; padding: 10px; margin: 5px 0; border-left: 4px solid #ffc107; }
    .finding { background: #f8f9fa; padding: 10px; margin: 5px 0; border-left: 4px solid #007bff; }
  </style>
</head>
<body>
  <h1>${report.title}</h1>
  <p>Generated: ${report.data.metadata.generatedAt.toISOString()}</p>
  
  <h2>Summary</h2>
  <div class="metric">Findings: <strong>${report.data.summary.totalFindings}</strong></div>
  <div class="metric">Removals: <strong>${report.data.summary.completedRemovals}/${report.data.summary.totalRemovals}</strong></div>
  ${report.data.summary.privacyScore ? `<div class="score">${report.data.summary.privacyScore}</div>` : ''}
  
  ${report.data.recommendations?.length ? `
  <h2>Recommendations</h2>
  ${report.data.recommendations.map(r => `<div class="recommendation">${r}</div>`).join('')}
  ` : ''}
</body>
</html>`;
  }

  /**
   * Convert report to Markdown
   */
  private toMarkdown(report: Report): string {
    return `# ${report.title}

**Generated:** ${report.data.metadata.generatedAt.toISOString()}

## Summary

| Metric | Value |
|--------|-------|
| Total Findings | ${report.data.summary.totalFindings} |
| Total Removals | ${report.data.summary.totalRemovals} |
| Completed | ${report.data.summary.completedRemovals} |
| Pending | ${report.data.summary.pendingRemovals} |
| Failed | ${report.data.summary.failedRemovals} |
${report.data.summary.privacyScore ? `| Privacy Score | ${report.data.summary.privacyScore}/100 |` : ''}

${report.data.recommendations?.length ? `## Recommendations

${report.data.recommendations.map((r, i) => `${i + 1}. ${r}`).join('\n')}` : ''}
`;
  }

  /**
   * Get default title for report type
   */
  private getDefaultTitle(type: ReportType): string {
    const titles: Record<ReportType, string> = {
      summary: 'Privacy Protection Summary',
      detailed: 'Detailed Privacy Analysis',
      executive: 'Executive Privacy Report',
      compliance: 'Compliance Report',
      breach: 'Breach Impact Report',
      custom: 'Custom Privacy Report',
    };
    return titles[type] || 'Privacy Report';
  }

  /**
   * Get report by ID
   */
  getReport(id: string): Report | undefined {
    return this.reports.get(id);
  }

  /**
   * Get recent reports
   */
  getRecentReports(limit = 10): Report[] {
    return Array.from(this.reports.values())
      .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime())
      .slice(0, limit);
  }

  /**
   * Delete report
   */
  deleteReport(id: string): boolean {
    return this.reports.delete(id);
  }
}

export const reportGenerator = new ReportGenerator();
