import * as vscode from 'vscode';

export interface RAGResult {
  title: string;
  description: string;
  cve_id?: string;
  cwe_id?: string;
  severity: string;
  cvss_score?: number;
  source: string;
  tags: string[];
  score: number;
}

export class ResearchTreeProvider implements vscode.TreeDataProvider<vscode.TreeItem> {
  private _onDidChangeTreeData = new vscode.EventEmitter<void>();
  readonly onDidChangeTreeData = this._onDidChangeTreeData.event;

  private lastQuery = '';
  private results: RAGResult[] = [];

  setResults(query: string, results: RAGResult[]) {
    this.lastQuery = query;
    this.results = results;
    this._onDidChangeTreeData.fire();
  }

  getChildren(element?: vscode.TreeItem): vscode.ProviderResult<vscode.TreeItem[]> {
    if (!element) {
      if (!this.lastQuery) return [new vscode.TreeItem('Run "Query Intelligence" to search the vulnerability DB')];
      return [new vscode.TreeItem(`Query: "${this.lastQuery}" — ${this.results.length} results`)];
    }
    if (element.contextValue === 'query-result') {
      const result = this.results.find((_, i) => `result-${i}` === element.id);
      if (!result) return [];
      const children = [
        new TreeItem(`CVSS: ${result.cvss_score ?? 'N/A'}`, vscode.TreeItemCollapsibleState.None),
        new TreeItem(`Severity: ${result.severity}`, vscode.TreeItemCollapsibleState.None),
        new TreeItem(`Source: ${result.source}`, vscode.TreeItemCollapsibleState.None),
        new TreeItem(`Tags: ${result.tags.join(', ')}`, vscode.TreeItemCollapsibleState.None),
      ];
      if (result.cve_id) children.unshift(new TreeItem(`CVE: ${result.cve_id}`, vscode.TreeItemCollapsibleState.None));
      if (result.cwe_id) children.unshift(new TreeItem(`CWE: ${result.cwe_id}`, vscode.TreeItemCollapsibleState.None));
      return children;
    }
    return this.results.map((r, i) => {
      const item = new vscode.TreeItem(`${r.title} (${(r.score * 100).toFixed(0)}%)`);
      item.contextValue = 'query-result';
      item.id = `result-${i}`;
      item.collapsibleState = vscode.TreeItemCollapsibleState.Collapsed;
      item.tooltip = r.description;
      return item;
    });
  }

  getTreeItem(element: vscode.TreeItem) { return element; }
  refresh() { this._onDidChangeTreeData.fire(); }
}

class TreeItem extends vscode.TreeItem {
  constructor(label: string, collapsible?: vscode.TreeItemCollapsibleState) {
    super(label, collapsible ?? vscode.TreeItemCollapsibleState.None);
  }
}