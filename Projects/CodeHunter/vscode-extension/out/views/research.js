"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.ResearchTreeProvider = void 0;
const vscode = __importStar(require("vscode"));
class ResearchTreeProvider {
    constructor() {
        this._onDidChangeTreeData = new vscode.EventEmitter();
        this.onDidChangeTreeData = this._onDidChangeTreeData.event;
        this.lastQuery = '';
        this.results = [];
    }
    setResults(query, results) {
        this.lastQuery = query;
        this.results = results;
        this._onDidChangeTreeData.fire();
    }
    getChildren(element) {
        if (!element) {
            if (!this.lastQuery)
                return [new vscode.TreeItem('Run "Query Intelligence" to search the vulnerability DB')];
            return [new vscode.TreeItem(`Query: "${this.lastQuery}" — ${this.results.length} results`)];
        }
        if (element.contextValue === 'query-result') {
            const result = this.results.find((_, i) => `result-${i}` === element.id);
            if (!result)
                return [];
            const children = [
                new TreeItem(`CVSS: ${result.cvss_score ?? 'N/A'}`, vscode.TreeItemCollapsibleState.None),
                new TreeItem(`Severity: ${result.severity}`, vscode.TreeItemCollapsibleState.None),
                new TreeItem(`Source: ${result.source}`, vscode.TreeItemCollapsibleState.None),
                new TreeItem(`Tags: ${result.tags.join(', ')}`, vscode.TreeItemCollapsibleState.None),
            ];
            if (result.cve_id)
                children.unshift(new TreeItem(`CVE: ${result.cve_id}`, vscode.TreeItemCollapsibleState.None));
            if (result.cwe_id)
                children.unshift(new TreeItem(`CWE: ${result.cwe_id}`, vscode.TreeItemCollapsibleState.None));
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
    getTreeItem(element) { return element; }
    refresh() { this._onDidChangeTreeData.fire(); }
}
exports.ResearchTreeProvider = ResearchTreeProvider;
class TreeItem extends vscode.TreeItem {
    constructor(label, collapsible) {
        super(label, collapsible ?? vscode.TreeItemCollapsibleState.None);
    }
}
