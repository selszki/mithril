#!/usr/bin/env python3
"""
RedFlag Code Comparator — Compare agent code against reference patterns.
Retrieves similar patterns and scores deviations.
"""
import re
from typing import Optional
from dataclasses import dataclass

from .reference_db.chroma_store import ChromaStore, ReferencePattern
from logging_config import get_logger
log = get_logger("codereview.comparator")


@dataclass
class DeviationScore:
    overall: float  # 0-1, higher = closer to reference
    structural: float  # function/class structure similarity
    style: float  # naming, formatting consistency
    security: float  # security posture similarity


class CodeComparator:
    """
    Compares agent-written code against reference patterns from ChromaDB.
    Produces deviation scores and per-dimension comparison notes.
    """

    def __init__(self, store: Optional[ChromaStore] = None):
        self.store = store or ChromaStore()

    def compare(
        self,
        agent_code: str,
        language: str,
        pattern_type: Optional[str] = None,
        top_k: int = 5,
    ) -> dict:
        """
        Compare agent_code against top-k similar reference patterns.
        Returns deviation analysis and per-reference comparison details.
        """
        # Retrieve similar reference patterns
        references = self.store.search(
            code=agent_code,
            language=language,
            pattern_type=pattern_type,
            top_k=top_k,
        )

        if not references:
            # No references found — score neutral (50)
            return self._no_reference_result(agent_code, language)

        comparisons = []
        total_similarity = 0.0

        for ref in references:
            similarity = max(0.0, 1.0 - (ref.get("distance", 0.5) or 0.5))
            total_similarity += similarity

            # Compute per-dimension analysis
            struct_score = self._structural_similarity(agent_code, ref["code"])
            style_score = self._style_similarity(agent_code, ref["code"], language)
            sec_score = self._security_posture_similarity(agent_code, ref["code"])

            deviations = self._find_deviations(agent_code, ref["code"], language)
            strengths = self._find_strengths(agent_code, ref["code"], language)

            avg_dim_score = (struct_score + style_score + sec_score) / 3.0

            comparisons.append({
                "reference_file": ref["source_file"],
                "reference_repo": ref["source_repo"],
                "similarity_score": round(similarity, 3),
                "structural_score": round(struct_score, 3),
                "style_score": round(style_score, 3),
                "security_score": round(sec_score, 3),
                "agent_deviation": deviations,
                "reference_strength": strengths,
                "suggestion": self._make_suggestion(deviations, ref, language),
            })

        avg_similarity = total_similarity / len(references)

        # Convert to 0-100 scale: avg_similarity 0→0, 1→100
        overall_score = round(avg_similarity * 100, 1)

        return {
            "overall_score": overall_score,
            "reference_count": len(references),
            "comparisons": comparisons,
            "language": language,
        }

    def _structural_similarity(self, code: str, reference: str) -> float:
        """Compare structural features: function size, nesting depth, imports."""
        agent_fns = self._extract_functions(code)
        ref_fns = self._extract_functions(reference)

        if not agent_fns or not ref_fns:
            return 0.5  # neutral

        # Compare function count ratio
        fn_ratio = min(len(agent_fns), len(ref_fns)) / max(len(agent_fns), len(ref_fns), 1)

        # Compare average function length (in lines)
        agent_avg_len = sum(f["lines"] for f in agent_fns) / max(len(agent_fns), 1)
        ref_avg_len = sum(f["lines"] for f in ref_fns) / max(len(ref_fns), 1)
        len_ratio = min(agent_avg_len, ref_avg_len) / max(agent_avg_len, ref_avg_len, 1)

        # Compare nesting depth
        agent_depth = max((f["max_depth"] for f in agent_fns), default=0)
        ref_depth = max((f["max_depth"] for f in ref_fns), default=0)
        depth_ratio = min(agent_depth, ref_depth) / max(agent_depth, ref_depth, 1) if max(agent_depth, ref_depth) > 0 else 1.0

        return (fn_ratio * 0.3 + len_ratio * 0.4 + depth_ratio * 0.3)

    def _style_similarity(self, code: str, reference: str, language: str) -> float:
        """Compare naming conventions, comment density, formatting patterns."""
        # Naming conventions
        snake_case = len(re.findall(r'\b[a-z][a-z0-9_]{2,}\b', code))
        ref_snake = len(re.findall(r'\b[a-z][a-z0-9_]{2,}\b', reference))
        camel_case = len(re.findall(r'\b[a-z][a-z0-9]+[A-Z][a-z0-9]+\b', code))
        ref_camel = len(re.findall(r'\b[a-z][a-z0-9]+[A-Z][a-z0-9]+\b', reference))

        naming_score = 0.5
        if snake_case > 0 and ref_snake > 0:
            naming_score = min(snake_case, ref_snake) / max(snake_case, ref_snake)
        elif camel_case > 0 and ref_camel > 0:
            naming_score = min(camel_case, ref_camel) / max(camel_case, ref_camel)

        # Comment density
        comment_density = self._comment_density(code)
        ref_comment_density = self._comment_density(reference)
        comment_score = min(comment_density, ref_comment_density) / max(comment_density, ref_comment_density, 1)

        return naming_score * 0.5 + comment_score * 0.5

    def _security_posture_similarity(self, code: str, reference: str) -> float:
        """Check if agent code has the same security guards as the reference."""
        agent_has = {
            "input_validation": bool(re.search(r'(?:validate|sanitize|escape|check)', code, re.I)),
            "error_handling": bool(re.search(r'try:|except|finally|handle_error', code, re.I)),
            "logging": bool(re.search(r'log|logger|debug|info', code, re.I)),
            "auth_check": bool(re.search(r'(?:auth|permission|authorize|require)', code, re.I)),
            "sql_param": bool(re.search(r'(?:%s|\\$1|\\?|:\\w+|parameterized)', code)),
        }
        ref_has = {
            "input_validation": bool(re.search(r'(?:validate|sanitize|escape|check)', reference, re.I)),
            "error_handling": bool(re.search(r'try:|except|finally|handle_error', reference, re.I)),
            "logging": bool(re.search(r'log|logger|debug|info', reference, re.I)),
            "auth_check": bool(re.search(r'(?:auth|permission|authorize|require)', reference, re.I)),
            "sql_param": bool(re.search(r'(?:%s|\\$1|\\?|:\\w+|parameterized)', reference)),
        }

        matches = sum(1 for k in agent_has if agent_has[k] == ref_has[k])
        return matches / max(len(agent_has), 1)

    def _extract_functions(self, code: str) -> list[dict]:
        """Extract function definitions with line counts and max nesting depth."""
        fns = []
        lines = code.splitlines()
        in_fn = False
        fn_start = 0
        indent_level = 0

        fn_patterns = [
            r'^(\s*)def\s+(\w+)\s*\(', r'^(\s*)async\s+def\s+(\w+)\s*\(',
            r'^(\s*)function\s+(\w+)\s*\(', r'^(\s*)fn\s+(\w+)\s*\(',
            r'^(\s*)class\s+(\w+)', r'^(\s*)struct\s+(\w+)',
        ]
        fn_pattern = re.compile('|'.join(fn_patterns))

        for i, line in enumerate(lines):
            m = fn_pattern.match(line)
            if m:
                if in_fn:
                    fns.append({"start": fn_start, "lines": i - fn_start, "max_depth": indent_level})
                in_fn = True
                fn_start = i
                indent_level = len(m.group(1)) if m.group(1) else 0
            elif in_fn:
                current_indent = len(line) - len(line.lstrip())
                indent_level = max(indent_level, current_indent)

        if in_fn:
            fns.append({"start": fn_start, "lines": len(lines) - fn_start, "max_depth": indent_level})

        return fns

    def _comment_density(self, code: str) -> float:
        """Ratio of comment lines to total lines."""
        lines = [l.strip() for l in code.splitlines() if l.strip()]
        if not lines:
            return 0.0
        comments = sum(1 for l in lines if l.startswith('#') or l.startswith('//') or l.startswith('/*') or l.startswith('*'))
        return comments / len(lines)

    def _find_deviations(self, code: str, reference: str, language: str) -> str:
        """Describe how agent code deviates from the reference pattern."""
        deviations = []

        # Check for SQL injection risk
        if re.search(r'f["\']SELECT.*\{', code) or re.search(r'f["\']INSERT.*\{', code):
            deviations.append("Uses f-string interpolation in SQL query (SQL injection risk)")

        # Check for password in plaintext
        if re.search(r'password\s*=\s*["\'][^"\']+["\']', code, re.I):
            deviations.append("Hardcoded password or secret detected")

        # Check for eval/exec
        if re.search(r'\beval\s*\(|\bexec\s*\(', code):
            deviations.append("Uses eval() or exec() — code injection risk")

        # Check for missing error handling
        has_try = bool(re.search(r'\btry\s*:', code))
        has_except = bool(re.search(r'\bexcept\s+', code))
        if not has_try and not has_except and len(code.splitlines()) > 20:
            deviations.append("No exception handling in large code block")

        # Check for missing type hints
        if language == "python":
            has_hints = bool(re.search(r'->\s*\w+|: \w+', code))
            if not has_hints and len(code.splitlines()) > 10:
                deviations.append("Missing type hints")

        if not deviations:
            return "Minor deviations — code is close to reference standard"
        return "; ".join(deviations)

    def _find_strengths(self, code: str, reference: str, language: str) -> str:
        """Describe what agent code does well compared to reference."""
        strengths = []

        if re.search(r'(?:validate|sanitize|escape)', code, re.I):
            strengths.append("Includes input validation")
        if re.search(r'\btry\s*:\s*\w+.*except', code, re.DOTALL):
            strengths.append("Has proper error handling")
        if language == "python" and re.search(r'-> \w+|: \w+', code):
            strengths.append("Uses type hints")
        if re.search(r'(?:log|logger|debug|info)', code, re.I):
            strengths.append("Includes logging")
        if re.search(r'async\s+def|await\s+', code):
            strengths.append("Uses async/await correctly")

        if not strengths:
            return "Standard implementation"
        return "Good: " + ", ".join(strengths)

    def _make_suggestion(self, deviations: str, reference: dict, language: str) -> str:
        """Generate a specific fix suggestion based on deviation."""
        if "f-string" in deviations.lower() and "sql" in deviations.lower():
            return f"Replace f-string SQL with parameterized queries. See: {reference['source_file']}"
        if "hardcoded" in deviations.lower():
            return f"Move secrets to environment variables or a secrets manager. See: {reference['source_file']}"
        if "eval" in deviations.lower():
            return f"Replace eval() with safer alternatives. See: {reference['source_file']}"
        if "type hint" in deviations.lower():
            return f"Add type hints to function signatures. See: {reference['source_file']}"
        if "input validation" in deviations.lower():
            return f"Add input validation and sanitization. See: {reference['source_file']}"
        return f"Review against reference pattern: {reference['source_file']}"

    def _no_reference_result(self, code: str, language: str) -> dict:
        """Return neutral result when no references are available."""
        return {
            "overall_score": 50.0,
            "reference_count": 0,
            "comparisons": [],
            "language": language,
            "note": f"No reference patterns found for {language} — score is uncalibrated",
        }


if __name__ == "__main__":
    comparator = CodeComparator()

    test_code = """
def login_user(username, password):
    query = f\"SELECT * FROM users WHERE username = '{username}'\"
    db.execute(query)
    return True
"""

    result = comparator.compare(test_code, language="python")
    print(f"=== Code Comparator Test ===")
    print(f"  Score: {result['overall_score']}/100")
    print(f"  References: {result['reference_count']}")
    for c in result["comparisons"]:
        print(f"  [{c['reference_file']}] similarity={c['similarity_score']}, deviations: {c['agent_deviation']}")
