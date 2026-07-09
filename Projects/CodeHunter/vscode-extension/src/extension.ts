import * as vscode from 'vscode';
import { CodeHunterAPI } from './api/client';
import { FindingsTreeProvider } from './views/findings';
import { ResearchTreeProvider } from './views/research';
import { ScopeTreeProvider } from './views/scope';
import { ReportPanel } from './webview/reportPanel';
import type { Finding } from './types';

let extensionCtx: vscode.ExtensionContext;
let api: CodeHunterAPI;
let findingsProvider: FindingsTreeProvider;
let researchProvider: ResearchTreeProvider;
let scopeProvider: ScopeTreeProvider;
let debounceTimer: ReturnType<typeof setTimeout> | null = null;

const DECORATORS: Record<string, vscode.TextEditorDecorationType> = {
  CRITICAL: vscode.window.createTextEditorDecorationType({ overviewRulerColor: '#ff0000', textDecoration: 'underline wavy #ff0000' }),
  HIGH:     vscode.window.createTextEditorDecorationType({ overviewRulerColor: '#ff6600', textDecoration: 'underline wavy #ff6600' }),
  MEDIUM:   vscode.window.createTextEditorDecorationType({ overviewRulerColor: '#ffcc00', textDecoration: 'underline wavy #ffcc00' }),
  LOW:      vscode.window.createTextEditorDecorationType({ overviewRulerColor: '#00ccff', textDecoration: 'underline wavy #00ccff' }),
  INFO:     vscode.window.createTextEditorDecorationType({ overviewRulerColor: '#888888', textDecoration: 'underline wavy #888888' }),
};
const SKIP_DIRS = ['node_modules', '.git', 'dist', 'build', 'out', '__pycache__', '.venv'];

export function activate(ctx: vscode.ExtensionContext) {
  extensionCtx = ctx;
  const config = vscode.workspace.getConfiguration('codehunter');
  api = new CodeHunterAPI(config.get('apiUrl', 'http://localhost:8000') || 'http://localhost:8000', config.get('apiKey', '') || '');
  findingsProvider = new FindingsTreeProvider();
  researchProvider = new ResearchTreeProvider();
  scopeProvider = new ScopeTreeProvider();

  vscode.window.registerTreeDataProvider('codehunter.findings', findingsProvider);
  vscode.window.registerTreeDataProvider('codehunter.research', researchProvider);
  vscode.window.registerTreeDataProvider('codehunter.scope', scopeProvider);

  // Hover provider — inline to avoid circular import
  ctx.subscriptions.push(vscode.languages.registerHoverProvider('*', {
    provideHover(doc: vscode.TextDocument, pos: vscode.Position) {
      const fileFindings: Finding[] = (findingsProvider as any).findingsByFile?.get(doc.uri.toString()) ?? [];
      const f = fileFindings.find((f: Finding) => f.line_start === pos.line + 1);
      if (!f) return null;
      const md = new vscode.MarkdownString();
      md.appendMarkdown(`**${esc(f.title)}**  \`${f.severity}\`\n`);
      if (f.cvss_score) md.appendMarkdown(`CVSS: ${f.cvss_score}  `);
      if (f.cwe_id) md.appendMarkdown(`**CWE:** ${f.cwe_id}  `);
      if (f.cve_id) md.appendMarkdown(`**CVE:** ${f.cve_id}`);
      md.appendMarkdown(`\n\n${esc(f.description ?? '')}\n\n`);
      md.appendMarkdown(`**Impact:** ${esc(f.impact ?? 'N/A')}\n`);
      md.appendMarkdown(`**Remediation:** ${esc(f.remediation ?? 'N/A')}\n`);
      if (f.snippet) md.appendCodeblock(f.snippet, f.language);
      return new vscode.Hover(md);
    }
  }));

  ctx.subscriptions.push(
    vscode.commands.registerCommand('codehunter.analyze', () => { const ed = vscode.window.activeTextEditor; if (ed) runAnalyze(ed.document); }),
    vscode.commands.registerCommand('codehunter.generateReport', generateReport),
    vscode.commands.registerCommand('codehunter.contribute', contributeFinding),
    vscode.commands.registerCommand('codehunter.setScope', setProgramScope),
    vscode.commands.registerCommand('codehunter.queryIntel', queryIntelligence),
    vscode.commands.registerCommand('codehunter.clearFindings', () => { findingsProvider.clearAll(); vscode.commands.executeCommand('codehunter.findings.refresh'); }),
    vscode.commands.registerCommand('codehunter.findings.refresh', () => findingsProvider.refresh()),
  );

  const debounceMs = (config.get('debounceMs', 800) as number) || 800;
  ctx.subscriptions.push(
    vscode.workspace.onDidSaveTextDocument(doc => { if (shouldAnalyze(doc)) scheduleAnalyze(doc, debounceMs); }),
    vscode.workspace.onDidOpenTextDocument(doc => { if (shouldAnalyze(doc)) scheduleAnalyze(doc, debounceMs); }),
  );
  vscode.window.showInformationMessage('CodeHunter active — set API key in Settings to begin.');
}

function shouldAnalyze(doc: vscode.TextDocument) {
  return !SKIP_DIRS.some(d => doc.uri.fsPath.includes(d)) && doc.languageId !== 'plaintext';
}

function scheduleAnalyze(doc: vscode.TextDocument, ms: number) {
  if (debounceTimer) clearTimeout(debounceTimer);
  debounceTimer = setTimeout(() => runAnalyze(doc), ms);
}

async function runAnalyze(doc: vscode.TextDocument) {
  try {
    const enabled = (vscode.workspace.getConfiguration('codehunter').get<string[]>('enabledScanners')) || ['semgrep', 'bandit', 'trivy', 'gitleaks'];
    const findings = await api.analyze(doc.getText(), { filename: doc.fileName, language: doc.languageId, use_scanners: enabled });
    findingsProvider.addFindings(doc.uri.toString(), findings);
    renderDecorations(doc, findings);
    vscode.commands.executeCommand('codehunter.findings.refresh');
  } catch (err) { console.error('[CodeHunter]', err); }
}

function renderDecorations(doc: vscode.TextDocument, findings: Finding[]) {
  const uriStr = doc.uri.toString();
  for (const f of findings) {
    if (!f.line_start) continue;
    const dec = DECORATORS[f.severity];
    if (!dec) continue;
    const range = new vscode.Range(f.line_start - 1, 0, f.line_start - 1, doc.lineAt(f.line_start - 1).text.length);
    for (const ed of vscode.window.visibleTextEditors) {
      if (ed.document.uri.toString() === uriStr) ed.setDecorations(dec, [range]);
    }
  }
}

async function generateReport() {
  const ed = vscode.window.activeTextEditor;
  if (!ed || ed.selection.isEmpty) { vscode.window.showWarningMessage('Select vulnerable code first.'); return; }
  try {
    const report = await api.generateReport({ snippet: ed.document.getText(ed.selection), file_path: ed.document.fileName, language: ed.document.languageId });
    ReportPanel.createOrShow(extensionCtx, report);
  } catch (err) { vscode.window.showWarningMessage(`Report failed: ${err}`); }
}

async function contributeFinding() {
  const ed = vscode.window.activeTextEditor;
  if (!ed || ed.selection.isEmpty) { vscode.window.showWarningMessage('Select vulnerable code first.'); return; }
  const consent = await vscode.window.showWarningMessage('Submit anonymized finding to CodeHunter community DB?', { modal: true }, 'Submit', 'Cancel');
  if (consent !== 'Submit') return;
  try {
    await api.contribute({ snippet: ed.document.getText(ed.selection), file_path: ed.document.fileName });
    vscode.window.showInformationMessage('Finding contributed — thank you.');
  } catch (err) { vscode.window.showWarningMessage(`Contribute failed: ${err}`); }
}

async function setProgramScope() {
  const text = await vscode.window.showInputBox({ prompt: 'Paste program scope', placeHolder: '*.example.com, !*.internal, /api/v1/*' });
  if (text === undefined) return;
  scopeProvider.setScope(text);
  vscode.window.showInformationMessage('Scope configured.');
}

async function queryIntelligence() {
  const q = await vscode.window.showInputBox({ prompt: 'Query vulnerability intel (e.g. "JWT RS256 weakness")' });
  if (!q) return;
  try {
    const results = await api.ragQuery(q);
    researchProvider.setResults(q, results);
    vscode.commands.executeCommand('codehunter.research.focus');
  } catch (err) { vscode.window.showWarningMessage(`Query failed: ${err}`); }
}

function esc(s: string) { return s.replace(/[<>]/g, c => c === '<' ? '&lt;' : '&gt;'); }

export function deactivate() {
  if (debounceTimer) clearTimeout(debounceTimer);
  Object.values(DECORATORS).forEach(d => d.dispose());
}
