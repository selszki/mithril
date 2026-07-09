#!/usr/bin/env python3
"""
CodeChunker — AST-aware + heuristic code chunking for code-similarity RAG.
Extracts vulnerable code patterns from CVE references, community findings,
and scanner results for embedding and similarity search.
"""

import ast, re
from typing import Optional
from dataclasses import dataclass

@dataclass
class CodeChunk:
    chunk_id: str
    source_type: str          # cve | community | scanner | github
    source_id: str           # CVE ID, finding ID, or commit SHA
    language: str
    code: str
    context_before: str       # Surrounding code for provenance
    context_after: str
    line_start: int
    line_end: int
    is_vulnerable: bool       # True=vulnerable version, False=patched version
    cwe_id: Optional[str] = None
    framework: Optional[str] = None
    description: Optional[str] = None

# ── Language-specific AST chunkers ──────────────────────────────────────────────

class PythonChunker:
    """Chunk Python code at function/class boundaries, never mid-function."""

    @staticmethod
    def chunk(source: str, max_chunk: int = 800, overlap: int = 50) -> list[CodeChunk]:
        chunks, lines = [], source.split('\n')
        try:
            tree = ast.parse(source)
        except SyntaxError:
            return PythonChunker._heuristic_chunk(source, max_chunk, overlap)

        # Walk AST: collect top-level def/class positions
        boundaries = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if hasattr(node, 'lineno'):
                    boundaries.append((node.lineno - 1, node.end_lineno or node.lineno))

        boundaries.sort()
        if not boundaries:
            return PythonChunker._heuristic_chunk(source, max_chunk, overlap)

        # Merge small chunks, split large ones
        for i, (start, end) in enumerate(boundaries):
            func_lines = lines[start:end]
            code = '\n'.join(func_lines)
            if len(code) > max_chunk:
                # Split by statement within function
                sub = PythonChunker._split_by_statement(code, max_chunk, overlap)
                for j, sub_code in enumerate(sub):
                    offset = sum(len(l) + 1 for l in lines[:start])
                    chunks.append(CodeChunk(
                        chunk_id=f"py-{start}-{end}-{j}",
                        source_type="python_ast",
                        source_id="",
                        language="python",
                        code=sub_code,
                        context_before='\n'.join(lines[max(0, start-3):start]),
                        context_after='\n'.join(lines[end:min(len(lines), end+3)]),
                        line_start=start + 1,
                        line_end=end,
                        is_vulnerable=True,
                    ))
            else:
                chunks.append(CodeChunk(
                    chunk_id=f"py-{start}-{end}",
                    source_type="python_ast",
                    source_id="",
                    language="python",
                    code=code,
                    context_before='\n'.join(lines[max(0, start-3):start]),
                    context_after='\n'.join(lines[end:min(len(lines), end+3)]),
                    line_start=start + 1,
                    line_end=end,
                    is_vulnerable=True,
                ))
        return chunks

    @staticmethod
    def _split_by_statement(code: str, max_chunk: int, overlap: int) -> list[str]:
        """Split a large function at statement boundaries."""
        lines = code.split('\n')
        splits, current, size = [], [], 0
        indent_stack = [0]
        for line in lines:
            stripped = line.lstrip()
            if stripped and not stripped.startswith('#'):
                indent = len(line) - len(stripped)
                if indent <= min(indent_stack) and current:
                    if size > max_chunk:
                        splits.append('\n'.join(current))
                        current = current[-overlap:] if overlap else []
                        size = sum(len(l)+1 for l in current)
                    else:
                        splits.append('\n'.join(current))
                        current, size = [], 0
                indent_stack.append(indent)
            current.append(line)
            size += len(line) + 1
        if current:
            splits.append('\n'.join(current))
        return splits

    @staticmethod
    def _heuristic_chunk(source: str, max_chunk: int, overlap: int) -> list[CodeChunk]:
        """Fallback: chunk by line count with overlap."""
        lines = source.split('\n')
        chunks = []
        for i in range(0, len(lines), max_chunk - overlap):
            chunk_lines = lines[i:i + max_chunk]
            start_line = i + 1
            end_line = i + len(chunk_lines)
            chunks.append(CodeChunk(
                chunk_id=f"py-h-{i}",
                source_type="python_heuristic",
                source_id="",
                language="python",
                code='\n'.join(chunk_lines),
                context_before='\n'.join(lines[max(0, i-3):i]),
                context_after='\n'.join(lines[min(len(lines), end_line):end_line+3]),
                line_start=start_line,
                line_end=end_line,
                is_vulnerable=True,
            ))
        return chunks


class JavaScriptChunker:
    """Chunk JavaScript/TypeScript at function/arrow function/class boundaries."""

    FUNC_PAT = re.compile(
        r'\b(?:function\s+\w+|class\s+\w+|\w+\s*\([^)]*\)\s*(?::\s*\w+)?\s*\{)'
        r'|\b(?:const|let|var)\s+\w+\s*=\s*(?:async\s+)?(?:\([^)]*\)|[^;)])+?\s*=>'
        r'|\b(?:async\s+)?\w+\s*:\s*(?:[^;])+?\s*=>',
        re.MULTILINE
    )

    @staticmethod
    def chunk(source: str, max_chunk: int = 800, overlap: int = 50) -> list[CodeChunk]:
        lines = source.split('\n')
        boundaries = []
        for m in JavaScriptChunker.FUNC_PAT.finditer(source):
            start = source[:m.start()].count('\n')
            end = source[:m.end()].count('\n') + 5
            boundaries.append((start, min(end, len(lines))))

        if not boundaries:
            return JavaScriptChunker._heuristic_chunk(source, max_chunk, overlap)

        chunks = []
        for i, (start, end) in enumerate(boundaries):
            if start >= len(lines):
                continue
            func_lines = lines[start:min(end, len(lines))]
            code = '\n'.join(func_lines)
            if len(code) > max_chunk:
                for j, sub in enumerate(func_lines[::max(1, max_chunk//50)]):
                    chunks.append(CodeChunk(
                        chunk_id=f"js-{start}-{j}",
                        source_type="javascript",
                        source_id="",
                        language="javascript",
                        code='\n'.join(sub),
                        context_before='\n'.join(lines[max(0, start-3):start]),
                        context_after='\n'.join(lines[min(len(lines), end):end+3]),
                        line_start=start + 1,
                        line_end=min(end, len(lines)),
                        is_vulnerable=True,
                    ))
            else:
                chunks.append(CodeChunk(
                    chunk_id=f"js-{start}-{end}",
                    source_type="javascript",
                    source_id="",
                    language="javascript",
                    code=code,
                    context_before='\n'.join(lines[max(0, start-3):start]),
                    context_after='\n'.join(lines[min(len(lines), end):end+3]),
                    line_start=start + 1,
                    line_end=min(end, len(lines)),
                    is_vulnerable=True,
                ))
        return chunks

    @staticmethod
    def _heuristic_chunk(source: str, max_chunk: int, overlap: int) -> list[CodeChunk]:
        lines = source.split('\n')
        chunks = []
        for i in range(0, len(lines), max_chunk - overlap):
            chunk_lines = lines[i:i + max_chunk]
            chunks.append(CodeChunk(
                chunk_id=f"js-h-{i}",
                source_type="javascript_heuristic",
                source_id="",
                language="javascript",
                code='\n'.join(chunk_lines),
                context_before='\n'.join(lines[max(0, i-3):i]),
                context_after='\n'.join(lines[min(len(lines), i+max_chunk):i+max_chunk+3]),
                line_start=i + 1,
                line_end=i + len(chunk_lines),
                is_vulnerable=True,
            ))
        return chunks


class GenericChunker:
    """Fallback chunker for all other languages — splits by line count."""

    @staticmethod
    def chunk(source: str, max_chunk: int = 600, overlap: int = 40) -> list[CodeChunk]:
        lines = source.split('\n')
        chunks = []
        for i in range(0, len(lines), max_chunk - overlap):
            chunk_lines = lines[i:i + max_chunk]
            # Find blank-line boundaries to avoid splitting mid-logic
            start_blank = next((j for j in range(i, min(i+max_chunk, len(lines)))
                                if not lines[j].strip()), i)
            chunks.append(CodeChunk(
                chunk_id=f"gen-{i}",
                source_type="generic",
                source_id="",
                language="unknown",
                code='\n'.join(chunk_lines),
                context_before='\n'.join(lines[max(0, i-3):i]),
                context_after='\n'.join(lines[min(len(lines), i+max_chunk):i+max_chunk+3]),
                line_start=i + 1,
                line_end=i + len(chunk_lines),
                is_vulnerable=True,
            ))
        return chunks


CHUNKER_MAP = {
    "python": PythonChunker,
    "javascript": JavaScriptChunker,
    "typescript": JavaScriptChunker,
    "jsx": JavaScriptChunker,
    "tsx": JavaScriptChunker,
    "go": GenericChunker,
    "java": GenericChunker,
    "c": GenericChunker,
    "cpp": GenericChunker,
    "csharp": GenericChunker,
    "ruby": GenericChunker,
    "rust": GenericChunker,
    "php": GenericChunker,
    "swift": GenericChunker,
    "kotlin": GenericChunker,
}


def chunk_code(source: str, language: str, max_chunk: int = 800, overlap: int = 50) -> list[CodeChunk]:
    """
    Main entry point — routes to the appropriate language-specific chunker.
    Returns a list of CodeChunks ready for embedding.
    """
    lang = language.lower() if language else "unknown"
    chunker_class = CHUNKER_MAP.get(lang, GenericChunker)
    chunks = chunker_class.chunk(source, max_chunk, overlap)  # type: ignore[attr-defined]
    # Attach language to all chunks
    for chunk in chunks:
        chunk.language = lang
    return chunks


def chunk_cve_record(record: dict) -> list[CodeChunk]:
    """
    Chunk a CVE/vulnerability record that may contain code snippets.
    Extracts inline code from description fields and chunks it.
    Returns chunks with metadata from the CVE record.
    """
    chunks = []
    cve_id = record.get("cve_id", "")
    cwe_id = record.get("cwe_id")
    language = record.get("language", "")
    description = record.get("description", "")
    code_snippets = record.get("code_snippets", [])

    # Chunk explicit code snippets (highest quality)
    for i, snippet in enumerate(code_snippets):
        lang = snippet.get("language", language) if isinstance(snippet, dict) else language
        code = snippet.get("code", snippet) if isinstance(snippet, dict) else snippet
        code = code.strip()
        if len(code) < 20:  # Skip trivial snippets
            continue
        for chunk in chunk_code(code, lang):
            chunk.source_type = "cve"
            chunk.source_id = cve_id
            chunk.cwe_id = cwe_id
            chunk.framework = record.get("framework")
            chunk.description = description
            chunks.append(chunk)

    # Extract inline code from description ( fenced blocks, backtick blocks)
    inline_patterns = [
        r'```(?:\w+)?\n(.*?)```',
        r'`([^`\n]{20,})`',  # backtick blocks ≥20 chars
    ]
    for pat in inline_patterns:
        for m in re.finditer(pat, description, re.DOTALL):
            code = m.group(1).strip() if m.lastindex else m.group(0).strip()
            if len(code) > 30:
                for chunk in chunk_code(code, language):
                    chunk.source_type = "cve_description"
                    chunk.source_id = cve_id
                    chunk.cwe_id = cwe_id
                    chunk.description = description[:200]
                    chunks.append(chunk)

    return chunks


def chunk_scanner_finding(finding: dict) -> list[CodeChunk]:
    """
    Chunk a canonical scanner Finding that contains a code snippet.
    Returns a single chunk (findings are typically small).
    """
    snippet = finding.get("snippet", "")
    if not snippet or len(snippet) < 20:
        return []
    chunks = chunk_code(snippet, finding.get("language", "unknown"))
    for chunk in chunks:
        chunk.source_type = "scanner"
        chunk.source_id = finding.get("id", "")
        chunk.scanner_source = finding.get("scanner_source", "unknown")
        chunk.cwe_id = finding.get("cwe_id")
        chunk.cve_id = finding.get("cve_id")
        chunk.framework = finding.get("framework")
        chunk.description = finding.get("description")
        chunk.is_vulnerable = True
    return chunks


def chunk_community_finding(finding: dict) -> list[CodeChunk]:
    """Chunk a community-contributed finding."""
    snippet = finding.get("snippet", "")
    if not snippet or len(snippet) < 20:
        return []
    chunks = chunk_code(snippet, finding.get("language", "unknown"))
    for chunk in chunks:
        chunk.source_type = "community"
        chunk.source_id = finding.get("id", "")
        chunk.cwe_id = finding.get("cwe_id")
        chunk.description = finding.get("description") or finding.get("title", "")
        chunk.is_vulnerable = True
    return chunks


if __name__ == "__main__":
    # Self-test
    test_py = '''
def unsafe_query(user_id):
    query = "SELECT * FROM users WHERE id=" + user_id
    cursor.execute(query)
    return cursor.fetchall()

def safe_query(user_id):
    cursor.execute("SELECT * FROM users WHERE id=%s", (user_id,))
    return cursor.fetchall()
'''
    chunks = chunk_code(test_py, "python")
    print(f"[+] Python: {len(chunks)} chunks")
    for c in chunks:
        print(f"  [{c.line_start}-{c.line_end}] {c.code[:60]!r}...")

    test_js = '''
async function handleLogin(req, res) {
  const query = "SELECT * FROM users WHERE id=" + req.params.id;
  const result = await db.query(query);
  return res.json(result);
}
'''
    chunks = chunk_code(test_js, "javascript")
    print(f"[+] JavaScript: {len(chunks)} chunks")


class CodeChunker:
    """
    Unified code chunker — dispatches to the right chunker by language.
    Python → PythonChunker, JavaScript/TypeScript → JavaScriptChunker, else → GenericChunker.
    """
    def __init__(self, max_chunk: int = 200):
        self.max_chunk = max_chunk

    def chunk(self, code: str, language: str, filename: str = "code") -> list[CodeChunk]:
        lang = (language or "unknown").lower()
        if lang in {"python", "py"}:
            return PythonChunker.chunk(code, max_chunk=self.max_chunk)
        if lang in {"javascript", "typescript", "jsx", "tsx"}:
            return JavaScriptChunker.chunk(code, max_chunk=self.max_chunk)
        return GenericChunker.chunk(code, max_chunk=self.max_chunk)
