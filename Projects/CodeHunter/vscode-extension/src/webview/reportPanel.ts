import * as vscode from 'vscode';
import * as fs from 'fs';
import * as path from 'path';

export class ReportPanel {
  public static currentPanel: vscode.WebviewPanel | undefined;
  private static readonly panelType = 'codehunter-report';

  public static createOrShow(ctx: vscode.ExtensionContext, report: string) {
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

  private static buildHtml(report: string): string {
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