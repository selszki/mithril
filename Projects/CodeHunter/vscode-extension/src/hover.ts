import { Hover, MarkdownString, TextDocument, Position } from 'vscode';
import type { Finding } from './types';

/** Build the markdown tooltip for a finding. */
function buildMd(f: Finding, similar = 0): MarkdownString {
  const md = new MarkdownString();
  md.appendMarkdown(`**${esc(f.title)}**  \`${f.severity}\`  \n`);
  md.appendMarkdown(`${esc(f.description ?? '')}  \n\n`);
  md.appendMarkdown(`**Impact:** ${esc(f.impact ?? 'N/A')}  \n`);
  md.appendMarkdown(`**Remediation:** ${esc(f.remediation ?? 'N/A')}  \n`);
  if (f.cvss_score) md.appendMarkdown(`**CVSS:** ${f.cvss_score}  \n`);
  if (f.cwe_id) md.appendMarkdown(`**CWE:** ${f.cwe_id}  \n`);
  if (f.cve_id) md.appendMarkdown(`**CVE:** ${f.cve_id}  \n`);
  if (similar > 0) md.appendMarkdown(`  \n:warning: ${similar} similar finding(s) in community DB`);
  return md;
}

function esc(s: string) { return s.replace(/[<>]/g, c => c === '<' ? '&lt;' : '&gt;'); }

/** vscode Hover provider — registered in extension.ts via registerHoverProvider. */
export const codeHunterHoverProvider = {
  provideHover(doc: TextDocument, pos: Position): Hover | null {
    // findingsByFile is attached to the FindingsTreeProvider singleton by extension.ts
    const uri = doc.uri.toString();
    const fileFindings: Finding[] = (globalThis as any).__codeHunterFindings?.get(uri) ?? [];
    const atLine = fileFindings.find((f: Finding) => f.line_start === pos.line + 1);
    if (!atLine) return null;
    const similar = (atLine as any)._similarCount ?? 0;
    return new Hover(buildMd(atLine, similar));
  }
};
