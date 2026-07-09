import * as vscode from 'vscode';

export interface ScopeRule {
  pattern: string;
  type: 'in_scope' | 'out_of_scope';
}

export class ScopeTreeProvider implements vscode.TreeDataProvider<vscode.TreeItem> {
  private _onDidChangeTreeData = new vscode.EventEmitter<void>();
  readonly onDidChangeTreeData = this._onDidChangeTreeData.event;

  private rawText = '';
  private inScope: ScopeRule[] = [];
  private outScope: ScopeRule[] = [];

  setScope(text: string) {
    this.rawText = text;
    this.parseScope(text);
    this._onDidChangeTreeData.fire();
  }

  private parseScope(text: string) {
    this.inScope = [];
    this.outScope = [];
    const inRe = /(?:in[-\s]?scope|include)[:\s]+([^\n]+)/gi;
    const outRe = /(?:out[-\s]?of[-\s]?scope|exclude)[:\s]+([^\n]+)/gi;
    let match;
    while ((match = inRe.exec(text)) !== null) {
      for (const pat of match[1].split(/[,\n]/)) {
        const p = pat.trim(); if (p) this.inScope.push({ pattern: p, type: 'in_scope' });
      }
    }
    while ((match = outRe.exec(text)) !== null) {
      for (const pat of match[1].split(/[,\n]/)) {
        const p = pat.trim(); if (p) this.outScope.push({ pattern: p, type: 'out_of_scope' });
      }
    }
    // Fallback: if no tags found, treat every line as a pattern
    if (this.inScope.length === 0 && this.outScope.length === 0) {
      for (const line of text.split('\n')) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        if (trimmed.startsWith('!') || trimmed.startsWith('-')) {
          this.outScope.push({ pattern: trimmed.slice(1).trim(), type: 'out_of_scope' });
        } else {
          this.inScope.push({ pattern: trimmed, type: 'in_scope' });
        }
      }
    }
  }

  getChildren(element?: vscode.TreeItem): vscode.ProviderResult<vscode.TreeItem[]> {
    if (!element) {
      const roots = [
        new vscode.TreeItem(`In Scope (${this.inScope.length})`, vscode.TreeItemCollapsibleState.Expanded),
        new vscode.TreeItem(`Out of Scope (${this.outScope.length})`, vscode.TreeItemCollapsibleState.Expanded),
      ];
      roots[0].id = 'in-scope-root';
      roots[1].id = 'out-scope-root';
      if (!this.rawText) roots[0].label += ' — paste program scope first';
      return roots;
    }
    if (element.id === 'in-scope-root') return this.inScope.map(p => new vscode.TreeItem(`✓ ${p.pattern}`));
    if (element.id === 'out-scope-root') return this.outScope.map(p => new vscode.TreeItem(`✗ ${p.pattern}`));
    return [];
  }

  getTreeItem(element: vscode.TreeItem) { return element; }
  refresh() { this._onDidChangeTreeData.fire(); }
}