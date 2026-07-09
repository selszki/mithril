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
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.CodeHunterAPI = void 0;
const vscode = __importStar(require("vscode"));
const axios_1 = __importDefault(require("axios"));
class CodeHunterAPI {
    constructor(baseUrl, apiKey) {
        this.client = axios_1.default.create({
            baseURL: baseUrl,
            headers: apiKey ? { Authorization: `Bearer ${apiKey}` } : {},
            timeout: 60000,
        });
    }
    async analyze(code, options = {}) {
        try {
            const resp = await this.client.post('/analyze', {
                code,
                filename: options.filename,
                language: options.language,
                use_scanners: options.use_scanners || ['semgrep', 'bandit', 'trivy', 'gitleaks'],
                scope: options.scope,
            });
            return resp.data.findings || [];
        }
        catch (err) {
            vscode.window.showWarningMessage(`CodeHunter /analyze failed: ${err}`);
            return [];
        }
    }
    async ragQuery(query, topK = 10) {
        try {
            const resp = await this.client.post('/rag/query', { query, top_k: topK });
            return resp.data.results || [];
        }
        catch (err) {
            vscode.window.showWarningMessage(`CodeHunter /rag/query failed: ${err}`);
            return [];
        }
    }
    async generateReport(finding) {
        try {
            const resp = await this.client.post('/report/generate', finding);
            return resp.data.report || '';
        }
        catch (err) {
            vscode.window.showWarningMessage(`CodeHunter /report/generate failed: ${err}`);
            return '';
        }
    }
    async contribute(finding) {
        try {
            await this.client.post('/community/contribute', finding);
        }
        catch (err) {
            vscode.window.showWarningMessage(`CodeHunter /community/contribute failed: ${err}`);
            throw err;
        }
    }
    async health() {
        try {
            const resp = await this.client.get('/health');
            return resp.status === 200;
        }
        catch {
            return false;
        }
    }
}
exports.CodeHunterAPI = CodeHunterAPI;
