import * as vscode from "vscode";
import axios, { AxiosInstance } from "axios";

// ── Types ──────────────────────────────────────────────────────────────────
interface RedFlagAlert {
  id: number;
  severity: string;
  alert_type: string;
  message: string;
  created_at: string;
}

interface RedFlagConfig {
  apiKey: string;
  apiUrl: string;
  autoScan: boolean;
  autoScanOnCommit: boolean;
  alertSeverityFilter: string;
  dashboardUrl: string;
}

// ── State ───────────────────────────────────────────────────────────────────
let apiClient: AxiosInstance | null = null;
let alertsView: AlertsViewProvider | null = null;
let statusBar: vscode.StatusBarItem | null = null;
let outputChannel: vscode.OutputChannel | null = null;

const EXT_NAMESPACE = "redflag";
const STATUS_BAR_PRIORITY = 100;

function getConfig(): RedFlagConfig {
  const c = vscode.workspace.getConfiguration(EXT_NAMESPACE);
  return {
    apiKey: c.get<string>("apiKey") || "",
    apiUrl: c.get<string>("apiUrl") || "http://localhost:8020",
    autoScan: c.get<boolean>("autoScan") || false,
    autoScanOnCommit: c.get<boolean>("autoScanOnCommit") || false,
    alertSeverityFilter: c.get<string>("alertSeverityFilter") || "HIGH",
    dashboardUrl: c.get<string>("dashboardUrl") || "https://app.mithril.security/dashboard",
  };
}

function getApiClient(): AxiosInstance {
  const cfg = getConfig();
  if (!apiClient) {
    apiClient = axios.create({
      baseURL: cfg.apiUrl,
      timeout: 10_000,
      headers: cfg.apiKey ? { "X-API-Key": cfg.apiKey } : {},
    });
  }
  return apiClient;
}

// ── Utilities ─────────────────────────────────────────────────────────────
async function apiGet<T>(path: string): Promise<T | null> {
  try {
    const resp = await getApiClient().get<T>(path);
    return resp.data;
  } catch (err: any) {
    log(`API GET ${path} failed: ${err.message}`);
    return null;
  }
}

function log(msg: string) {
  if (!outputChannel) {
    outputChannel = vscode.window.createOutputChannel("RedFlag");
  }
  outputChannel.appendLine(`[${new Date().toISOString()}] ${msg}`);
}

function severityColor(sev: string): string {
  return { CRITICAL: "#dc2626", HIGH: "#ea580c", MEDIUM: "#ca8a04", LOW: "#16a34a" }[sev] || "#6b7280";
}

// ── Login / Configure ─────────────────────────────────────────────────────
async function login() {
  const apiKey = await vscode.window.showInputBox({
    prompt: "Enter your RedFlag API key",
    password: true,
    ignoreFocusOut: true,
  });
  if (!apiKey) return;

  const cfg = getConfig();
  await vscode.workspace.getConfiguration(EXT_NAMESPACE).update("apiKey", apiKey, true);
  apiClient = null; // reset client so it picks up new key

  // Test the key
  const test = await apiGet<{ status: string }>("/health");
  if (test) {
    vscode.window.showInformationMessage("✅ RedFlag connected successfully.");
    await refreshAlerts();
  } else {
    vscode.window.showWarningMessage("⚠️ API key set but could not reach RedFlag API. Check apiUrl.");
  }
}

// ── Alerts Tree View ───────────────────────────────────────────────────────
class AlertsViewProvider implements vscode.TreeDataProvider<AlertTreeItem> {
  private _onDidChangeTreeData = new vscode.EventEmitter<AlertTreeItem | void>();
  readonly onDidChangeTreeData = this._onDidChangeTreeData.event;
  private alerts: RedFlagAlert[] = [];

  async refresh() {
    const data = await apiGet<{ alerts: RedFlagAlert[] }>("/alerts");
    this.alerts = data?.alerts || [];
    this._onDidChangeTreeData.fire();
    this.updateStatusBar();
  }

  updateStatusBar() {
    if (!statusBar) return;
    const crit = this.alerts.filter(a => a.severity === "CRITICAL").length;
    const high = this.alerts.filter(a => a.severity === "HIGH").length;
    if (crit > 0) {
      statusBar.text = `$(alert-fill) RedFlag: ${crit} critical`;
      statusBar.color = "#dc2626";
    } else if (high > 0) {
      statusBar.text = `$(alert-fill) RedFlag: ${high} high`;
      statusBar.color = "#ea580c";
    } else {
      statusBar.text = `$(shield-check) RedFlag: clean`;
      statusBar.color = "#16a34a";
    }
    statusBar.show();
  }

  getTreeItem(item: AlertTreeItem): vscode.TreeItem {
    const treeItem = new vscode.TreeItem(
      `${item.alert.severity} · ${item.alert.alert_type}`,
      vscode.TreeItemCollapsibleState.None,
    );
    treeItem.tooltip = item.alert.message;
    treeItem.label = {
      label: `[${item.alert.severity}] ${item.alert.alert_type}`,
      highlights: [[0, item.alert.severity.length]],
    };
    treeItem.iconPath = new vscode.ThemeColor(
      item.alert.severity === "CRITICAL"
        ? "errorForeground"
        : item.alert.severity === "HIGH"
        ? "errorForeground"
        : "warningForeground",
    );
    treeItem.command = {
      command: "redflag.showAlertDetail",
      title: "Show Alert Detail",
      arguments: [item.alert],
    };
    return treeItem;
  }

  getChildren(): AlertTreeItem[] {
    return this.alerts.map(a => new AlertTreeItem(a));
  }
}

class AlertTreeItem extends vscode.TreeItem {
  constructor(public alert: RedFlagAlert) {
    super(alert.alert_type, vscode.TreeItemCollapsibleState.None);
  }
}

// ── Alert Detail Webview ────────────────────────────────────────────────────
async function showAlertDetail(alert: RedFlagAlert) {
  const panel = vscode.window.createWebviewPanel(
    "redflag.alert",
    `Alert: ${alert.alert_type}`,
    vscode.ViewColumn.One,
    { enableFind: false, retainContextWhenHidden: true },
  );

  const cfg = getConfig();
  const color = severityColor(alert.severity);

  panel.webview.html = `<!DOCTYPE html>
<html lang="en"><head>
<meta charset="UTF-8">
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: -apple-system, system-ui, sans-serif; background: #0f1117; color: #e2e8f0; padding: 24px; }
  .badge { display: inline-block; padding: 4px 12px; border-radius: 4px; font-size: 12px; font-weight: 700;
           background: ${color}; color: #fff; text-transform: uppercase; }
  h1 { font-size: 20px; margin: 16px 0 8px; }
  .meta { font-size: 12px; color: #64748b; margin-bottom: 16px; }
  .msg { background: #1e293b; border-radius: 6px; padding: 16px; font-size: 14px; line-height: 1.6; }
  .actions { margin-top: 20px; display: flex; gap: 8px; }
  button { padding: 8px 16px; border-radius: 6px; border: none; cursor: pointer; font-size: 13px; }
  .btn-primary { background: #6366f1; color: #fff; }
  .btn-secondary { background: #1e293b; color: #cbd5e1; border: 1px solid #334155; }
  a { color: #818cf8; }
</style>
</head>
<body>
  <span class="badge">${alert.severity}</span>
  <h1>${alert.alert_type}</h1>
  <div class="meta">Alert #${alert.id} · ${alert.created_at}</div>
  <div class="msg">${alert.message}</div>
  <div class="actions">
    <button class="btn-primary" onclick="resolveAlert(${alert.id})">✅ Resolve</button>
    <button class="btn-secondary" onclick="openDashboard()">🌐 Open Dashboard</button>
  </div>
  <script>
    async function resolveAlert(id) {
      try {
        const cfg = ${JSON.stringify(cfg)};
        const res = await fetch(\`\${cfg.apiUrl}/alerts/\${id}/resolve\`, {
          method: "POST",
          headers: cfg.apiKey ? { "X-API-Key": cfg.apiKey } : {},
        });
        if (res.ok) {
          document.body.innerHTML = "<p>✅ Alert resolved. This tab will close.</p>";
          setTimeout(() => window.close(), 1500);
        }
      } catch(e) { alert("Failed: " + e.message); }
    }
    function openDashboard() {
      vscode.postMessage({ command: "openDashboard", url: "${cfg.dashboardUrl}" });
    }
  </script>
</body>
</html>`;

  panel.webview.onDidReceiveMessage(async (msg) => {
    if (msg.command === "openDashboard") {
      vscode.env.openExternal(vscode.Uri.parse(msg.url));
    }
  });
}

// ── Scan Commands ────────────────────────────────────────────────────────────
async function scanBreach() {
  const editor = vscode.window.activeTextEditor;
  if (!editor) {
    vscode.window.showWarningMessage("No active editor.");
    return;
  }
  const selection = editor.document.getText(editor.selection);
  const email = selection.trim() || await vscode.window.showInputBox({
    prompt: "Enter email address to scan",
    ignoreFocusOut: true,
  });
  if (!email) return;

  const cfg = getConfig();
  if (!cfg.apiKey) {
    vscode.window.showWarningMessage("RedFlag API key not configured. Run RedFlag: Login first.");
    return;
  }

  await vscode.window.withProgress(
    { location: vscode.ProgressLocation.Notification, title: "RedFlag breach scan…" },
    async () => {
      const result = await apiGet<any>(`/breach/${encodeURIComponent(email)}`);
      if (!result) {
        vscode.window.showErrorMessage("RedFlag API unreachable. Check your connection.");
        return;
      }

      const score = result.exposure_score ?? 0;
      const level = result.exposure_level ?? "LOW";
      const total = result.total_breaches ?? 0;

      const color = severityColor(
        level === "CRITICAL" ? "CRITICAL" : level === "HIGH" ? "HIGH"
        : level === "MEDIUM" ? "MEDIUM" : "LOW",
      );

      const items: string[] = [];
      if (total > 0) {
        const breaches = (result.all_breaches || []).slice(0, 5);
        for (const b of breaches) {
          items.push(`🔴 ${b.Name || b.name} (${b.BreachDate || b.date})`);
        }
        if (result.total_breaches > 5) {
          items.push(`... and ${result.total_breaches - 5} more.`);
        }
      } else {
        items.push("✅ No breaches found.");
      }

      const chosen = await vscode.window.showInformationMessage(
        `Breach scan for ${email}: score ${score} (${level})`,
        { modal: true, detail: items.join("\n") },
        "Open Dashboard",
      );
      if (chosen === "Open Dashboard") {
        vscode.env.openExternal(vscode.Uri.parse(cfg.dashboardUrl));
      }
    },
  );
}

async function scanDomain() {
  const editor = vscode.window.activeTextEditor;
  if (!editor) {
    vscode.window.showWarningMessage("No active editor.");
    return;
  }
  const word = editor.document.getText(editor.selection).trim()
    || await vscode.window.showInputBox({ prompt: "Enter domain to scan", ignoreFocusOut: true });
  if (!word) return;

  const cfg = getConfig();
  if (!cfg.apiKey) {
    vscode.window.showWarningMessage("RedFlag API key not configured. Run RedFlag: Login first.");
    return;
  }

  await vscode.window.withProgress(
    { location: vscode.ProgressLocation.Notification, title: "RedFlag DNS scan…" },
    async () => {
      const result = await apiGet<any>(`/scan/domain/${encodeURIComponent(word)}`);
      if (!result) {
        vscode.window.showErrorMessage("RedFlag API unreachable.");
        return;
      }
      const score = result.threat_score ?? 0;
      const level = result.threat_level ?? "LOW";
      const risks = (result.risks || []).join(", ") || "none";

      await vscode.window.showInformationMessage(
        `DNS scan for ${word}: score ${score} (${level})`,
        { modal: true, detail: `Risks: ${risks}` },
      );
    },
  );
}

async function showAlerts() {
  if (!alertsView) return;
  await alertsView.refresh();
  await vscode.commands.executeCommand("redflag.alertsView.refresh");
}

async function addToMonitor() {
  const email = await vscode.window.showInputBox({
    prompt: "Enter email to add to continuous monitoring",
    ignoreFocusOut: true,
  });
  if (!email) return;

  const domain = await vscode.window.showInputBox({
    prompt: "Associated domain (optional)",
    ignoreFocusOut: true,
  });

  const cfg = getConfig();
  if (!cfg.apiKey) {
    vscode.window.showWarningMessage("RedFlag API key not configured.");
    return;
  }

  try {
    const resp = await getApiClient().post("/monitor/add", { email, domain: domain || "" });
    if (resp.status === 200 || resp.status === 201) {
      vscode.window.showInformationMessage(`✅ ${email} added to RedFlag monitoring.`);
    } else {
      vscode.window.showWarningMessage(`⚠️ ${resp.data?.message || "Failed to add."}`);
    }
  } catch (err: any) {
    vscode.window.showErrorMessage(`Error: ${err.message}`);
  }
}

async function openDashboard() {
  const cfg = getConfig();
  await vscode.env.openExternal(vscode.Uri.parse(cfg.dashboardUrl));
}

// ── Auto-scan on open ──────────────────────────────────────────────────────
async function autoScan() {
  const cfg = getConfig();
  if (!cfg.autoScan || !cfg.apiKey) return;
  try {
    const summary = await apiGet<any>("/dashboard/summary");
    if (summary && summary.unresolved_alerts > 0) {
      vscode.window.showWarningMessage(
        `🔔 RedFlag: ${summary.unresolved_alerts} unresolved alert(s) — run RedFlag: Show Alerts`,
      );
    }
  } catch {}
}

// ── Activate ──────────────────────────────────────────────────────────────
export function activate(ctx: vscode.ExtensionContext) {
  log("RedFlag extension activating…");

  // Status bar
  statusBar = vscode.window.createStatusBarItem("redflag.status", vscode.StatusBarAlignment.Left, STATUS_BAR_PRIORITY);
  statusBar.text = "$(shield) RedFlag";
  statusBar.command = "redflag.showAlerts";
  statusBar.show();
  ctx.subscriptions.push(statusBar);

  // Register tree view
  alertsView = new AlertsViewProvider();
  vscode.window.registerTreeDataProvider("redflag.alertsView", alertsView);
  ctx.subscriptions.push(vscode.commands.registerCommand("redflag.alertsView.refresh", showAlerts));

  // Commands
  const commands: [string, (args: any) => Promise<void>][] = [
    ["redflag.login", login],
    ["redflag.scanBreach", scanBreach],
    ["redflag.scanDomain", scanDomain],
    ["redflag.showAlerts", showAlerts],
    ["redflag.showAlertDetail", (a) => showAlertDetail(a as RedFlagAlert)],
    ["redflag.addToMonitor", addToMonitor],
    ["redflag.configure", () => vscode.commands.executeCommand("workbench.action.openSettings", `${EXT_NAMESPACE}.apiKey`)],
    ["redflag.openDashboard", openDashboard],
  ];

  for (const [name, fn] of commands) {
    ctx.subscriptions.push(vscode.commands.registerCommand(name, fn));
  }

  // Check login state
  const cfg = getConfig();
  if (cfg.apiKey) {
    refreshAlerts();
  } else {
    statusBar.text = "$(shield) RedFlag: not configured";
    statusBar.color = "#64748b";
  }

  // Auto-scan on workspace open
  ctx.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument(() => autoScan()),
  );

  log("RedFlag extension activated.");
}

async function refreshAlerts() {
  if (alertsView) {
    await alertsView.refresh();
  }
}

export function deactivate() {
  if (statusBar) statusBar.dispose();
  if (outputChannel) outputChannel.dispose();
}
