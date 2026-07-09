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
exports.ScopeTreeProvider = void 0;
const vscode = __importStar(require("vscode"));
class ScopeTreeProvider {
    constructor() {
        this._onDidChangeTreeData = new vscode.EventEmitter();
        this.onDidChangeTreeData = this._onDidChangeTreeData.event;
        this.rawText = '';
        this.inScope = [];
        this.outScope = [];
    }
    setScope(text) {
        this.rawText = text;
        this.parseScope(text);
        this._onDidChangeTreeData.fire();
    }
    parseScope(text) {
        this.inScope = [];
        this.outScope = [];
        const inRe = /(?:in[-\s]?scope|include)[:\s]+([^\n]+)/gi;
        const outRe = /(?:out[-\s]?of[-\s]?scope|exclude)[:\s]+([^\n]+)/gi;
        let match;
        while ((match = inRe.exec(text)) !== null) {
            for (const pat of match[1].split(/[,\n]/)) {
                const p = pat.trim();
                if (p)
                    this.inScope.push({ pattern: p, type: 'in_scope' });
            }
        }
        while ((match = outRe.exec(text)) !== null) {
            for (const pat of match[1].split(/[,\n]/)) {
                const p = pat.trim();
                if (p)
                    this.outScope.push({ pattern: p, type: 'out_of_scope' });
            }
        }
        // Fallback: if no tags found, treat every line as a pattern
        if (this.inScope.length === 0 && this.outScope.length === 0) {
            for (const line of text.split('\n')) {
                const trimmed = line.trim();
                if (!trimmed || trimmed.startsWith('#'))
                    continue;
                if (trimmed.startsWith('!') || trimmed.startsWith('-')) {
                    this.outScope.push({ pattern: trimmed.slice(1).trim(), type: 'out_of_scope' });
                }
                else {
                    this.inScope.push({ pattern: trimmed, type: 'in_scope' });
                }
            }
        }
    }
    getChildren(element) {
        if (!element) {
            const roots = [
                new vscode.TreeItem(`In Scope (${this.inScope.length})`, vscode.TreeItemCollapsibleState.Expanded),
                new vscode.TreeItem(`Out of Scope (${this.outScope.length})`, vscode.TreeItemCollapsibleState.Expanded),
            ];
            roots[0].id = 'in-scope-root';
            roots[1].id = 'out-scope-root';
            if (!this.rawText)
                roots[0].label += ' — paste program scope first';
            return roots;
        }
        if (element.id === 'in-scope-root')
            return this.inScope.map(p => new vscode.TreeItem(`✓ ${p.pattern}`));
        if (element.id === 'out-scope-root')
            return this.outScope.map(p => new vscode.TreeItem(`✗ ${p.pattern}`));
        return [];
    }
    getTreeItem(element) { return element; }
    refresh() { this._onDidChangeTreeData.fire(); }
}
exports.ScopeTreeProvider = ScopeTreeProvider;
