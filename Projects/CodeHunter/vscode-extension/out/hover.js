"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.codeHunterHoverProvider = void 0;
const vscode_1 = require("vscode");
/** Build the markdown tooltip for a finding. */
function buildMd(f, similar = 0) {
    const md = new vscode_1.MarkdownString();
    md.appendMarkdown(`**${esc(f.title)}**  \`${f.severity}\`  \n`);
    md.appendMarkdown(`${esc(f.description ?? '')}  \n\n`);
    md.appendMarkdown(`**Impact:** ${esc(f.impact ?? 'N/A')}  \n`);
    md.appendMarkdown(`**Remediation:** ${esc(f.remediation ?? 'N/A')}  \n`);
    if (f.cvss_score)
        md.appendMarkdown(`**CVSS:** ${f.cvss_score}  \n`);
    if (f.cwe_id)
        md.appendMarkdown(`**CWE:** ${f.cwe_id}  \n`);
    if (f.cve_id)
        md.appendMarkdown(`**CVE:** ${f.cve_id}  \n`);
    if (similar > 0)
        md.appendMarkdown(`  \n:warning: ${similar} similar finding(s) in community DB`);
    return md;
}
function esc(s) { return s.replace(/[<>]/g, c => c === '<' ? '&lt;' : '&gt;'); }
/** vscode Hover provider — registered in extension.ts via registerHoverProvider. */
exports.codeHunterHoverProvider = {
    provideHover(doc, pos) {
        // findingsByFile is attached to the FindingsTreeProvider singleton by extension.ts
        const uri = doc.uri.toString();
        const fileFindings = globalThis.__codeHunterFindings?.get(uri) ?? [];
        const atLine = fileFindings.find((f) => f.line_start === pos.line + 1);
        if (!atLine)
            return null;
        const similar = atLine._similarCount ?? 0;
        return new vscode_1.Hover(buildMd(atLine, similar));
    }
};
