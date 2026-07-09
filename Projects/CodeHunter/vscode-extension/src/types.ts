export interface Finding {
  id: string;
  title: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  scanner_source: string;
  cwe_id?: string;
  cve_id?: string;
  language?: string;
  framework?: string;
  file_path?: string;
  line_start?: number;
  line_end?: number;
  snippet?: string;
  description?: string;
  cvss_score?: number;
  cvss_vector?: string;
  remediation?: string;
  impact?: string;
  confidence?: 'HIGH' | 'MEDIUM' | 'LOW';
  is_verified?: boolean;
  is_false_positive?: boolean;
  created_at?: string;
}

export interface ScanResponse {
  findings: Finding[];
  scan_time_ms: number;
  scanners_run: string[];
  similar_findings?: RAGResult[];
}

export interface RAGResult {
  cve_id?: string;
  cwe_id?: string;
  title: string;
  description: string;
  severity: string;
  cvss_score?: number;
  source: string;
  tags: string[];
  score: number;
}

export interface AnalyzeOptions {
  filename?: string;
  language?: string;
  use_scanners?: string[];
  scope?: { in_scope: string[]; out_of_scope: string[] };
}