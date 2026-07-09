import * as vscode from 'vscode';

export interface Finding {
  id: string;
  title: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  scanner_source: string;
  cwe_id?: string;
  cve_id?: string;
  file_path?: string;
  line_start?: number;
  line_end?: number;
  snippet?: string;
  description?: string;
  cvss_score?: number;
  remediation?: string;
  confidence?: string;
  is_verified?: boolean;
  is_false_positive?: boolean;
}

export class FindingsTreeProvider implements vscode.TreeDataProvider<vscode.TreeItem> {
  private _onDidChangeTreeData = new vscode.EventEmitter<void>();
  readonly onDidChangeTreeData = this._onDidChangeTreeData.event;

  findingsByFile = new Map<string, Finding[]>();
  private severityFilters = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']);

  refresh() { this._onDidChangeTreeData.fire(); }
  clearAll() { this.findingsByFile.clear(); this.refresh(); }

  toggleSeverityFilter(severity: string) {
    if (this.severityFilters.has(severity)) {
      this.severityFilters.delete(severity);
    } else {
      this.severityFilters.add(severity);
    }
    this.refresh();
  }

  addFindings(uri: string, findings: Finding[]) {
    const filtered = findings.filter(f => this.severityFilters.has(f.severity));
    this.findingsByFile.set(uri, filtered);
    this.refresh();
  }

  getChildren(element?: vscode.TreeItem): vscode.ProviderResult<vscode.TreeItem[]> {
    if (!element) {
      // Root: group by file
      const files = [...this.findingsByFile.keys()];
      if (files.length === 0) return [new vscode.TreeItem('No findings — run analysis or save a file')];
      return files.map(uri => this.fileItem(uri));
    }
    if (element.contextValue === 'file') {
      const findings = this.findingsByFile.get(element.id || '') || [];
      return findings.map(f => this.findingItem(f));
    }
    return [];
  }

  fileItem(uri: string): vscode.TreeItem {
    const findings = this.findingsByFile.get(uri) || [];
    const crit = findings.filter(f => f.severity === 'CRITICAL').length;
    const high = findings.filter(f => f.severity === 'HIGH').length;
    const label = uri.split(/[/\\]/).pop() || uri;
    const item = new vscode.TreeItem(`${label} (${crit}🔴 ${high}🟠 ${findings.length - crit - high}🟡)`);
    item.contextValue = 'file';
    item.id = uri;
    item.collapsibleState = vscode.TreeItemCollapsibleState.Expanded;
    item.iconPath = vscode.ThemeIcon.File;
    return item;
  }

  findingItem(f: Finding): vscode.TreeItem {
    const sev = f.severity || 'INFO';
    const label = `[${sev}] ${f.title || 'Unknown finding'}`;
    const item = new vscode.TreeItem(label);
    item.contextValue = 'finding';
    item.id = f.id;
    item.tooltip = [
      `Severity: ${sev}`,
      f.cwe_id ? `CWE: ${f.cwe_id}` : '',
      f.cve_id ? `CVE: ${f.cve_id}` : '',
      f.description || '',
      f.remediation ? `Remediation: ${f.remediation}` : '',
    ].filter(Boolean).join('\n');
    item.iconPath = new vscode.ThemeIcon(sev === 'CRITICAL' ? 'error' : sev === 'HIGH' ? 'warning' : 'info');
    item.command = {
      command: 'vscode.open',
      title: 'Open File',
      arguments: [vscode.Uri.file(f.file_path || ''), { selection: f.line_start ? new vscode.Range(f.line_start - 1, 0, f.line_start - 1, 0) : undefined }],
    };
    return item;
  }

  getTreeItem(element: vscode.TreeItem): vscode.TreeItem { return element; }
}