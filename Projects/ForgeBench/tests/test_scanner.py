#!/usr/bin/env python3
"""
ForgeBench Benchmark Suite
Tests known AI-written code patterns against known human-written patterns.
"""
import pytest, tempfile, pathlib, os, sys
from dataclasses import dataclass, field

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent.parent / "src"))
from scanner.forge_scanner import PATTERNS, ARCH_BENCHMARKS, scan_file, scan_architecture


# ── Test Case Registry ─────────────────────────────────────────────────────────
# Each test case: code that SHOULD trigger certain pattern IDs

class TestSuite:
    """Structured test cases with assertions."""

    @staticmethod
    def run_check(name: str, code: str, expect: list[str], forbid: list[str], ai_flag: bool):
        """Run a single check: code + expected findings + findings that must NOT appear."""
        with tempfile.NamedTemporaryFile(suffix=".py", mode='w', delete=False) as f:
            f.write(code)
            f.flush()
            path = pathlib.Path(f.name)
        try:
            content = path.read_text()
            findings = scan_file(path, content)
            found_ids = {f.pattern_id for f in findings}

            missing = set(expect) - found_ids
            unexpected = found_ids & set(forbid)
            assert not missing, f"[{name}] Expected findings not found: {missing}. Got: {found_ids}"
            assert not unexpected, f"[{name}] Forbidden findings appeared: {unexpected}"
            print(f"  ✓ {name} ({len(findings)} findings, AI={ai_flag})")
        finally:
            os.unlink(f.name)


# ── Security Tests ─────────────────────────────────────────────────────────────

    def test_security_hardcoded_secret(self):
        self.run_check("Hardcoded API Key",
            'API_KEY = "sk_live_abc123xyz789secretkey"\nDB_PASS = "super_secret"\n',
            expect=["HARDCODED_SECRET"], forbid=[], ai_flag=False)

    def test_security_sql_injection(self):
        self.run_check("SQL Injection via string interpolation",
            'def get_user(uid):\n    cursor.execute(f"SELECT * FROM users WHERE id = {uid}")\n',
            expect=["SQL_INJECTION_RISK"], forbid=[], ai_flag=False)

    def test_security_weak_crypto_md5(self):
        self.run_check("MD5 for password hashing",
            'import hashlib\ndef hashpw(p): return hashlib.md5(p.encode()).hexdigest()\n',
            expect=["WEAK_CRYPTO"], forbid=[], ai_flag=False)

    def test_security_path_traversal(self):
        self.run_check("Path traversal via string concat",
            'path = "/safe/" + user_input + "/file.txt"\nopen(path)',
            expect=["PATH_TRAVERSAL"], forbid=[], ai_flag=False)

    def test_security_parameterized_query_no_finding(self):
        self.run_check("Parameterized query (clean)",
            'cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))\n',
            expect=[], forbid=["SQL_INJECTION_RISK"], ai_flag=False)

    def test_security_insecure_temp_file(self):
        self.run_check("Insecure temp file",
            'f = tempfile.NamedTemporaryFile(delete=False)\n',
            expect=["INSECURE_TEMP"], forbid=[], ai_flag=False)

    def test_security_weak_crypto_des(self):
        self.run_check("DES encryption (broken)",
            'from Crypto.Cipher import DES\ncipher = DES.new(key)\n',
            expect=["WEAK_CRYPTO"], forbid=[], ai_flag=False)

    def test_security_hardcoded_bearer(self):
        self.run_check("Hardcoded Bearer token",
            'BEARER_TOKEN = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0"\n',
            expect=["HARDCODED_SECRET"], forbid=[], ai_flag=False)


# ── Completeness Tests ─────────────────────────────────────────────────────────

    def test_completeness_todo_stub(self):
        self.run_check("TODO/FIXME stub",
            '# TODO: implement this later\ndef foo():\n    pass  # placeholder\n',
            expect=["TODO_STUB"], forbid=[], ai_flag=True)

    def test_completeness_empty_handler(self):
        self.run_check("Empty except with pass",
            'try:\n    x = risky()\nexcept:\n    pass\n',
            expect=["EMPTY_HANDLER"], forbid=[], ai_flag=True)

    def test_completeness_proper_exception_handling(self):
        self.run_check("Proper exception handling",
            'try:\n    x = risky()\nexcept ValueError as e:\n    logger.error(f"Failed: {e}")\n    raise\nexcept Exception:\n    logger.exception("Unexpected error")\n',
            expect=[], forbid=["EMPTY_HANDLER"], ai_flag=False)

    def test_completeness_null_index_access(self):
        self.run_check("Index access without guard",
            'def first(lst): return lst[0]\n',
            expect=["NULL_SILENCE"], forbid=[], ai_flag=True)

    def test_completeness_null_guard(self):
        self.run_check("Null guard with default",
            'first = items[0] if items else None\n',
            expect=[], forbid=["NULL_SILENCE"], ai_flag=False)

    def test_completeness_fake_test(self):
        self.run_check("Fake tautological test",
            'def test_ok():\n    assert True == True\n    assert result is not None\n',
            expect=["FAKE_TEST"], forbid=[], ai_flag=True)

    def test_completeness_no_timeout_http(self):
        self.run_check("HTTP without timeout",
            'r = requests.get(url)\n',
            expect=["NO_TIMEOUT"], forbid=[], ai_flag=True)

    def test_completeness_http_with_timeout(self):
        self.run_check("HTTP with timeout",
            'r = requests.get(url, timeout=(3.05, 27))\n',
            expect=[], forbid=["NO_TIMEOUT"], ai_flag=False)


# ── Performance Tests ──────────────────────────────────────────────────────────

    def test_performance_n_plus_1_query(self):
        self.run_check("N+1 query in loop",
            'for uid in user_ids:\n    orders.extend(db.find({"user_id": uid}))\n',
            expect=["N_PLUS_1"], forbid=[], ai_flag=True)

    def test_performance_batch_query_clean(self):
        self.run_check("Batch query (clean)",
            'db.orders.find({"user_id": {"$in": user_ids}})\n',
            expect=[], forbid=["N_PLUS_1"], ai_flag=False)

    def test_performance_string_concat_loop(self):
        self.run_check("String concat in loop",
            'out = ""\nfor x in items:\n    out += f"{x}\\n"\n',
            expect=["STRING_CONCAT_LOOP"], forbid=[], ai_flag=False)

    def test_performance_string_join_clean(self):
        self.run_check("String join (efficient)",
            'out = "".join(f"{x}\\n" for x in items)\n',
            expect=[], forbid=["STRING_CONCAT_LOOP"], ai_flag=False)

    def test_performance_god_object_params(self):
        self.run_check("God object - many params",
            'def f(a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q,r): pass\n',
            expect=["GOD_OBJECT"], forbid=[], ai_flag=True)


# ── Architecture Tests ─────────────────────────────────────────────────────────

    def test_architecture_factory_overeng(self):
        self.run_check("Over-engineered factory",
            'class IServiceFactory:\n    def create(self): return ServiceImpl()\n',
            expect=["OVER_ENGINEERING"], forbid=[], ai_flag=True)

    def test_architecture_copy_paste(self):
        self.run_check("Context blindness - duplicate logic",
            'def verify(): pass\ndef verify(): pass\n',
            expect=["COPY_PASTE_REUSE"], forbid=[], ai_flag=True)

    def test_architecture_meaningless_names(self):
        self.run_check("Meaningless variable names",
            'data, info, temp, stuff, item, obj, manager = get_stuff()\n',
            expect=["MEANINGLESS_NAME"], forbid=[], ai_flag=True)


# ── Style Tests ─────────────────────────────────────────────────────────────────

    def test_style_magic_number(self):
        self.run_check("Magic numbers in code",
            'if count > 86400000: return False\ntime.sleep(30)\n',
            expect=["MAGIC_NUMBER"], forbid=[], ai_flag=False)

    def test_style_constant_named(self):
        self.run_check("Named constant (no magic number finding)",
            'MAX_DURATION_MS = 86400000\nif elapsed > MAX_DURATION_MS: return False\n',
            expect=[], forbid=["MAGIC_NUMBER"], ai_flag=False)


# ── Meta Tests ─────────────────────────────────────────────────────────────────

    def test_meta_all_patterns_defined(self):
        """Every anti-pattern has complete definition."""
        for pat in PATTERNS:
            assert pat.id and pat.name
            assert pat.severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
            assert pat.category in ("completeness", "security", "performance", "architecture", "style")
            assert pat.patterns, f"No patterns: {pat.id}"
            assert pat.fix, f"No fix: {pat.id}"
            assert pat.references, f"No references: {pat.id}"
        print(f"  ✓ All {len(PATTERNS)} anti-patterns fully defined")

    def test_meta_all_arch_benchmarks(self):
        """Every architectural benchmark has patterns."""
        for key, bench in ARCH_BENCHMARKS.items():
            assert bench.get("good_patterns"), f"No good patterns: {key}"
            assert bench.get("bad_patterns"), f"No bad patterns: {key}"
        print(f"  ✓ All {len(ARCH_BENCHMARKS)} arch benchmarks defined")

    def test_meta_scanner_binary_safe(self):
        """Scanner doesn't crash on binary."""
        with tempfile.NamedTemporaryFile(suffix=".py", delete=False) as f:
            f.write(b'\x00\x01\x00\x03\xff\xfe')
            f.flush()
            findings = scan_file(pathlib.Path(f.name), b'\x00\x01\x00\x03\xff\xfe'.decode('latin-1'))
        os.unlink(f.name)
        assert isinstance(findings, list)
        print("  ✓ Binary file handling safe")

    def test_meta_scanner_large_file(self):
        """Scanner handles large files."""
        large = "x = 1\n" * 10000
        with tempfile.NamedTemporaryFile(suffix=".py", mode='w', delete=False) as f:
            f.write(large)
            f.flush()
            findings = scan_file(pathlib.Path(f.name), large)
        os.unlink(f.name)
        assert isinstance(findings, list)
        print("  ✓ Large file (10k lines) OK")


if __name__ == "__main__":
    # Run directly as script
    suite = TestSuite()
    for name in dir(suite):
        if name.startswith("test_"):
            print(f"Running {name}...")
            getattr(suite, name)()
    print("\nAll tests passed!")