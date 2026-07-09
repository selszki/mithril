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
exports.ReportPanel = void 0;
const vscode = __importStar(require("vscode"));
class ReportPanel {
    static createOrShow(ctx, report) {
        const column = vscode.window.activeTextEditor?.viewColumn || vscode.ViewColumn.One;
        if (this.currentPanel) {
            this.currentPanel.webview.html = this.buildHtml(report);
            this.currentPanel.reveal(column, true);
            return;
        }
        const panel = vscode.window.createWebviewPanel(this.panelType, 'CodeHunter Report', column, { enableScripts: true });
        panel.webview.html = this.buildHtml(report);
        this.currentPanel = panel;
        panel.onDidDispose(() => { this.currentPanel = undefined; });
    }
    static buildHtml(report) {
        const escaped = report.replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\n/g, '<br>');
        return `<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>CodeHunter Report</title>
<style>
  body { font-family: -apple-system, sans-serif; padding: 20px; background: #1e1e1e; color: #d4d4d4; }
  pre { background: #2d2d2d; padding: 16px; border-radius: 6px; white-space: pre-wrap; }
  h1 { color: #ff6600; font-size: 18px; }
  h2 { color: #ffcc00; font-size: 14px; margin-top: 20px; }
  .severity-crITICAL { color: #ff4444; font-weight: bold; }
  .severity-HIGH { color: #ff8844; font-weight: bold; }
  .severity-MEDIUM { color: #ffcc00; }
  .copy-btn { background: #0e639c; color: white; border: none; padding: 6px 16px; border-radius: 4px; cursor: pointer; margin-top: 10px; }
</style></head><body>
  <h1>🔍 CodeHunter Report</h1>
  <button class="copy-btn" onclick="copyReport()">📋 Copy Report</button>
  <pre id="report">${escaped}</pre>
  <script>
    function copyReport() {
      const text = document.getElementById('report').innerText;
      navigator.clipboard.writeText(text);
      document.querySelector('.copy-btn').textContent = '✅ Copied!';
    }
  </script>
</body></html>`;
    }
}
exports.ReportPanel = ReportPanel;
ReportPanel.panelType = 'codehunter-report';
