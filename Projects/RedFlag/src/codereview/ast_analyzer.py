#!/usr/bin/env python3
"""
RedFlag AST Analyzer — Deep static analysis via AST parsing.
Extracts function signatures, control flow complexity, imports, and type annotations.
"""
import ast, re, tokenize
from io import StringIO
from typing import Optional
from dataclasses import dataclass

from logging_config import get_logger
log = get_logger("codereview.ast")


@dataclass
class FuncInfo:
    name: str
    start_line: int
    end_line: int
    param_names: list[str]
    param_types: list[Optional[str]]  # None if no annotation
    return_type: Optional[str]
    local_vars: list[str]
    calls: list[str]  # functions called inside
    decorators: list[str]
    complexity: int  # cyclomatic complexity estimate


@dataclass
class ClassInfo:
    name: str
    start_line: int
    end_line: int
    methods: list[str]
    base_classes: list[str]
    docstring: Optional[str]


@dataclass
class ImportInfo:
    module: str
    names: list[str]
    alias: Optional[str]
    line: int


@dataclass
class ASTReport:
    file_path: str
    language: str
    total_lines: int
    blank_lines: int
    comment_lines: int
    functions: list[FuncInfo]
    classes: list[ClassInfo]
    imports: list[ImportInfo]
    complexity_score: int  # overall complexity score
    security_hints: list[str]  # AST-based security observations


def _count_calls(code: str) -> list[str]:
    """Extract function calls from code (best-effort without full AST for some languages)."""
    calls = []
    # Python: func(...) patterns
    for m in re.finditer(r'(\b[a-zA-Z_][a-zA-Z0-9_]*)\s*\(', code):
        name = m.group(1)
        if name not in {'if', 'while', 'for', 'try', 'with', 'return', 'raise', 'await', 'print', 'len', 'range', 'str', 'int', 'float', 'list', 'dict', 'set', 'tuple', 'type', 'isinstance', 'hasattr', 'getattr', 'setattr', 'open', 'enumerate', 'zip', 'map', 'filter', 'sum', 'min', 'max', 'abs', 'round'}:
            calls.append(name)
    return list(set(calls))


def _get_python_ast(code: str) -> Optional[ast.AST]:
    try:
        return ast.parse(code)
    except SyntaxError:
        return None


def _func_complexity(node: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    """Estimate cyclomatic complexity from AST."""
    score = 1
    for child in ast.walk(node):
        if isinstance(child, (ast.If, ast.While, ast.For, ast.AsyncFor)):
            score += 1
        elif isinstance(child, ast.BoolOp):
            score += len(child.values) - 1
    return score


def _extract_python_docstring(node: ast.AST) -> Optional[str]:
    docstring = ast.get_docstring(node)
    return docstring


class ASTAnalyzer:
    """
    Parses code into an AST and extracts structural information.
    Works with Python (native AST) and other languages via heuristics.
    """

    def analyze(self, code: str, language: str, file_path: str = "") -> ASTReport:
        if language == "python":
            return self._analyze_python(code, file_path)
        else:
            return self._analyze_heuristic(code, language, file_path)

    def _analyze_python(self, code: str, file_path: str) -> ASTReport:
        tree = _get_python_ast(code)
        if tree is None:
            return self._empty_report(file_path, "python")

        functions: list[FuncInfo] = []
        classes: list[ClassInfo] = []
        imports: list[ImportInfo] = []

        # Walk tree
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                params = [arg.arg for arg in node.args.args]
                param_types = []
                for arg, default in zip(node.args.args, [None] * len(node.args.args)):
                    annotation = None
                    if node.args.args and hasattr(node.args, 'posonlyargs'):
                        pass  # skip for now
                    param_types.append(annotation)

                return_type = None
                if node.returns:
                    if isinstance(node.returns, ast.Name):
                        return_type = node.returns.id
                    elif isinstance(node.returns, ast.Constant):
                        return_type = str(node.returns.value)

                # Extract calls from source (best effort)
                calls = _count_calls(ast.unparse(node))

                decorators = [d.attr if isinstance(d, ast.Attribute) else d.id if isinstance(d, ast.Name) else str(d)
                              for d in node.decorator_list]

                functions.append(FuncInfo(
                    name=node.name,
                    start_line=node.lineno,
                    end_line=node.end_lineno or node.lineno,
                    param_names=params,
                    param_types=[],  # simplified
                    return_type=return_type,
                    local_vars=[],  # could track assignments but complex
                    calls=calls,
                    decorators=decorators,
                    complexity=_func_complexity(node),
                ))

            elif isinstance(node, ast.ClassDef):
                methods = [n.name for n in node.body if isinstance(n, ast.FunctionDef)]
                bases = [b.id if isinstance(b, ast.Name) else str(b) for b in node.bases]
                classes.append(ClassInfo(
                    name=node.name,
                    start_line=node.lineno,
                    end_line=node.end_lineno or node.lineno,
                    methods=methods,
                    base_classes=bases,
                    docstring=_extract_python_docstring(node),
                ))

            elif isinstance(node, ast.Import):
                imports.append(ImportInfo(
                    module=node.names[0].name if node.names else "",
                    names=[a.name for a in node.names],
                    alias=None,
                    line=node.lineno,
                ))

            elif isinstance(node, ast.ImportFrom):
                imports.append(ImportInfo(
                    module=node.module or "",
                    names=[a.name for a in node.names],
                    alias=None,
                    line=node.lineno,
                ))

        total_lines = len(code.splitlines())
        blank_lines = sum(1 for l in code.splitlines() if not l.strip())
        comment_lines = sum(1 for l in code.splitlines() if l.strip().startswith('#'))

        complexity_score = max((f.complexity for f in functions), default=0)

        security_hints = self._python_security_hints(tree, functions)

        return ASTReport(
            file_path=file_path,
            language="python",
            total_lines=total_lines,
            blank_lines=blank_lines,
            comment_lines=comment_lines,
            functions=functions,
            classes=classes,
            imports=imports,
            complexity_score=complexity_score,
            security_hints=security_hints,
        )

    def _analyze_heuristic(self, code: str, language: str, file_path: str) -> ASTReport:
        """Fallback for non-Python languages using regex heuristics."""
        lines = code.splitlines()

        # Extract function signatures heuristically
        fn_patterns = {
            "typescript": r'(?:export\s+)?(?:async\s+)?function\s+(\w+)\s*\(([^\)]*)\)',
            "javascript": r'(?:export\s+)?(?:async\s+)?function\s+(\w+)\s*\(([^\)]*)\)',
            "go": r'func\s+(\w+)\s*\(([^)]*)\)',
            "rust": r'fn\s+(\w+)\s*<[^>]*>\s*\(([^)]*)\)|fn\s+(\w+)\s*\(([^)]*)\)',
            "java": r'(?:public|private|protected)?\s*(?:static\s+)?\w+\s+(\w+)\s*\(([^\)]*)\)',
        }

        functions: list[FuncInfo] = []
        fn_re = fn_patterns.get(language, r'(\w+)\s*\(([^\)]*)\)')

        for i, line in enumerate(lines, 1):
            m = re.search(r'function\s+(\w+)', line)
            if m:
                # count complexity via braces
                brace_count = line.count('{') + line.count('}')
                depth = 0
                max_depth = 0
                for j in range(i - 1, min(i + 50, len(lines))):
                    depth += lines[j].count('{') - lines[j].count('}')
                    max_depth = max(max_depth, depth)

                functions.append(FuncInfo(
                    name=m.group(1),
                    start_line=i,
                    end_line=i + 20,
                    param_names=[],
                    param_types=[],
                    return_type=None,
                    local_vars=[],
                    calls=_count_calls('\n'.join(lines[i:i+20])),
                    decorators=[],
                    complexity=brace_count + 1,
                ))

        total_lines = len(lines)
        comment_lines = sum(1 for l in lines if re.match(r'^\s*(//|#|/\*|\*)', l))

        return ASTReport(
            file_path=file_path,
            language=language,
            total_lines=total_lines,
            blank_lines=sum(1 for l in lines if not l.strip()),
            comment_lines=comment_lines,
            functions=functions,
            classes=[],
            imports=[],
            complexity_score=max((f.complexity for f in functions), default=1),
            security_hints=[],
        )

    def _python_security_hints(self, tree: ast.AST, functions: list[FuncInfo]) -> list[str]:
        hints = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Attribute):
                    if func.attr == 'system' and isinstance(func.value, ast.Name) and func.value.id == 'os':
                        hints.append("os.system() call detected — command injection risk")
                    elif func.attr in ('exec', 'eval') and isinstance(func.value, ast.Name):
                        hints.append(f"{func.attr}() call detected — code injection risk")
                if isinstance(func, ast.Name) and func.id in ('eval', 'exec', '__import__'):
                    hints.append(f"{func.id}() call detected — code injection risk")

        # Check for dangerous patterns
        for fn in functions:
            if fn.name in ('login', 'authenticate', 'verify', 'check_permission') and fn.complexity > 10:
                hints.append(f"Auth function '{fn.name}' has high complexity ({fn.complexity}) — hard to audit")

        return hints

    def _empty_report(self, file_path: str, language: str) -> ASTReport:
        return ASTReport(
            file_path=file_path,
            language=language,
            total_lines=0, blank_lines=0, comment_lines=0,
            functions=[], classes=[], imports=[],
            complexity_score=0, security_hints=[],
        )


def analyze_code_ast(code: str, language: str, file_path: str = "") -> ASTReport:
    """Convenience wrapper."""
    return ASTAnalyzer().analyze(code, language, file_path)


if __name__ == "__main__":
    test_code = """
def authenticate_user(username: str, password: str) -> bool:
    # Check credentials against database
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)
    result = cursor.fetchone()
    if result and result[2] == password:
        return True
    return False

async def fetch_data(endpoint: str) -> dict:
    import urllib.request
    response = urllib.request.urlopen(endpoint)
    return json.loads(response.read())
"""

    report = analyze_code_ast(test_code, "python", "auth.py")
    print(f"=== AST Analyzer ===")
    print(f"  Lines: {report.total_lines}, Functions: {len(report.functions)}")
    for fn in report.functions:
        print(f"    {fn.name}({', '.join(fn.param_names)}) → {fn.return_type}, complexity={fn.complexity}")
    for hint in report.security_hints:
        print(f"  Security hint: {hint}")