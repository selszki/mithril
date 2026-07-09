import * as vscode from 'vscode';
import axios, { AxiosInstance } from 'axios';
import type { AnalyzeOptions, Finding, ScanResponse, RAGResult } from '../types';

export class CodeHunterAPI {
  private client: AxiosInstance;

  constructor(baseUrl: string, apiKey: string) {
    this.client = axios.create({
      baseURL: baseUrl,
      headers: apiKey ? { Authorization: `Bearer ${apiKey}` } : {},
      timeout: 60_000,
    });
  }

  async analyze(code: string, options: AnalyzeOptions = {}): Promise<Finding[]> {
    try {
      const resp = await this.client.post<ScanResponse>('/analyze', {
        code,
        filename: options.filename,
        language: options.language,
        use_scanners: options.use_scanners || ['semgrep', 'bandit', 'trivy', 'gitleaks'],
        scope: options.scope,
      });
      return resp.data.findings || [];
    } catch (err) {
      vscode.window.showWarningMessage(`CodeHunter /analyze failed: ${err}`);
      return [];
    }
  }

  async ragQuery(query: string, topK = 10): Promise<RAGResult[]> {
    try {
      const resp = await this.client.post<{ results: RAGResult[] }>('/rag/query', { query, top_k: topK });
      return resp.data.results || [];
    } catch (err) {
      vscode.window.showWarningMessage(`CodeHunter /rag/query failed: ${err}`);
      return [];
    }
  }

  async generateReport(finding: {
    snippet: string;
    file_path: string;
    language?: string;
    title?: string;
    severity?: string;
  }): Promise<string> {
    try {
      const resp = await this.client.post<{ report: string }>('/report/generate', finding);
      return resp.data.report || '';
    } catch (err) {
      vscode.window.showWarningMessage(`CodeHunter /report/generate failed: ${err}`);
      return '';
    }
  }

  async contribute(finding: {
    snippet: string;
    file_path: string;
    title?: string;
    severity?: string;
    cwe_id?: string;
    description?: string;
  }): Promise<void> {
    try {
      await this.client.post('/community/contribute', finding);
    } catch (err) {
      vscode.window.showWarningMessage(`CodeHunter /community/contribute failed: ${err}`);
      throw err;
    }
  }

  async health(): Promise<boolean> {
    try {
      const resp = await this.client.get('/health');
      return resp.status === 200;
    } catch {
      return false;
    }
  }
}