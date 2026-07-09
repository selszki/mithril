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
exports.FindingsTreeProvider = void 0;
const vscode = __importStar(require("vscode"));
class FindingsTreeProvider {
    constructor() {
        this._onDidChangeTreeData = new vscode.EventEmitter();
        this.onDidChangeTreeData = this._onDidChangeTreeData.event;
        this.findingsByFile = new Map();
        this.severityFilters = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']);
    }
    refresh() { this._onDidChangeTreeData.fire(); }
    clearAll() { this.findingsByFile.clear(); this.refresh(); }
    toggleSeverityFilter(severity) {
        if (this.severityFilters.has(severity)) {
            this.severityFilters.delete(severity);
        }
        else {
            this.severityFilters.add(severity);
        }
        this.refresh();
    }
    addFindings(uri, findings) {
        const filtered = findings.filter(f => this.severityFilters.has(f.severity));
        this.findingsByFile.set(uri, filtered);
        this.refresh();
    }
    getChildren(element) {
        if (!element) {
            // Root: group by file
            const files = [...this.findingsByFile.keys()];
            if (files.length === 0)
                return [new vscode.TreeItem('No findings — run analysis or save a file')];
            return files.map(uri => this.fileItem(uri));
        }
        if (element.contextValue === 'file') {
            const findings = this.findingsByFile.get(element.id || '') || [];
            return findings.map(f => this.findingItem(f));
        }
        return [];
    }
    fileItem(uri) {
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
    findingItem(f) {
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
    getTreeItem(element) { return element; }
}
exports.FindingsTreeProvider = FindingsTreeProvider;
