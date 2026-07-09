#!/usr/bin/env python3
"""
MITHRILForge Runner — CLI entry point and product orchestration.
Provides the `forge` command-line interface for running audits and cycles.
"""
import os, json, sys
from datetime import datetime, timezone
from typing import Optional
from dataclasses import dataclass, field, asdict

from forge.engine import MITHRILEngine, DEFAULT_PRODUCTS

DEFAULT_OUTPUT_FORMAT = "summary"


@dataclass
class ProductConfig:
    name: str
    path: str
    auditor_persona: str
    auto_fix: bool = True
    escalate_threshold: str = "HIGH"


class MITHRILRunner:
    """
    CLI runner for MITHRILForge.
    Orchestrates audits and improvement cycles across all registered products.
    """

    def __init__(self, output_format: str = DEFAULT_OUTPUT_FORMAT):
        self.products: dict[str, ProductConfig] = {}
        self.output_format = output_format
        self.engine = MITHRILEngine()

        # Auto-load default products
        for p in DEFAULT_PRODUCTS:
            self.add_product(p["name"], p["path"], p["auditor_persona"],
                             p.get("auto_fix", True), p.get("escalate_threshold", "HIGH"))

    def add_product(self, name: str, path: str, auditor_persona: str,
                   auto_fix: bool = True, escalate_threshold: str = "HIGH"):
        self.products[name] = ProductConfig(
            name=name, path=path, auditor_persona=auditor_persona,
            auto_fix=auto_fix, escalate_threshold=escalate_threshold,
        )

    def run_product(self, name: str, format: Optional[str] = None) -> dict:
        """Run a full audit + improvement cycle for a single product."""
        cfg = self.products.get(name)
        if not cfg:
            return {"error": f"Unknown product: {name}"}

        product_path = cfg.path
        if not os.path.exists(product_path):
            return {"error": f"Path not found: {product_path}"}

        start = datetime.now(timezone.utc)
        output_format = format or self.output_format

        # Run full audit
        audit_result = self.engine.run_full_audit(product_path, verbose=False)
        score_before = self.engine.score_product(product_path)

        # Apply auto-fixes if enabled
        fixes_applied = 0
        if cfg.auto_fix:
            severity_to_fix = {"HIGH", "MEDIUM", "CRITICAL"}
            for finding in audit_result.get("findings", []):
                if finding["severity"] in severity_to_fix:
                    patch = self.engine.generate_fix(finding)
                    if patch and self._apply_patch(patch, product_path):
                        fixes_applied += 1

        # Re-score after fixes
        score_after = self.engine.score_product(product_path)
        improvement_pct = round((score_after - score_before) / score_before * 100, 1) if score_before > 0 else 0

        duration_ms = int((datetime.now(timezone.utc) - start).total_seconds() * 1000)

        if output_format == "json":
            return {
                "product": name,
                "score_before": round(score_before, 2),
                "score_after": round(score_after, 2),
                "improvement_pct": improvement_pct,
                "findings_count": len(audit_result.get("findings", [])),
                "fixes_applied": fixes_applied,
                "duration_ms": duration_ms,
                "findings": audit_result.get("findings", []),
            }
        elif output_format == "summary":
            return {
                "product": name,
                "score_before": round(score_before, 2),
                "score_after": round(score_after, 2),
                "improvement_pct": improvement_pct,
                "findings_count": len(audit_result.get("findings", [])),
                "fixes_applied": fixes_applied,
                "duration_ms": duration_ms,
            }
        else:
            return {"error": f"Unknown format: {format}"}

    def _apply_patch(self, patch: dict, product_path: str) -> bool:
        """Apply a single patch to the product codebase."""
        try:
            file_rel = patch.get("file", "")
            if file_rel.startswith("/"):
                file_rel = file_rel.lstrip("/")
            path = os.path.join(product_path, file_rel)
            if not os.path.exists(path):
                return False

            with open(path) as f:
                lines = f.readlines()

            line_num = patch.get("line", 1)
            line_count = patch.get("line_count", 1)
            new_code = patch.get("new_code", "") + "\n"

            new_lines = lines[: line_num - 1]
            new_lines.append(new_code)
            if line_num + line_count - 1 < len(lines):
                new_lines.extend(lines[line_num + line_count - 1 :])

            with open(path, "w") as f:
                f.writelines(new_lines)
            return True
        except Exception:
            return False

    def run_all(self, format: Optional[str] = None) -> list[dict]:
        """Run audit + improvement cycle for all registered products."""
        results = []
        for name in self.products:
            try:
                result = self.run_product(name, format)
                results.append(result)
            except Exception as e:
                results.append({"product": name, "error": str(e)})
        return results

    def list_products(self) -> list[dict]:
        return [asdict(p) for p in self.products.values()]

    def summary(self) -> dict:
        """High-level summary of all products."""
        summaries = self.run_all(format="summary")
        total_findings = sum(s.get("findings_count", 0) for s in summaries if "error" not in s)
        total_fixes = sum(s.get("fixes_applied", 0) for s in summaries if "error" not in s)
        avg_improvement = sum(s.get("improvement_pct", 0) for s in summaries if "error" not in s) / max(1, len(summaries))

        return {
            "products_count": len(self.products),
            "total_findings": total_findings,
            "total_fixes_applied": total_fixes,
            "avg_improvement_pct": round(avg_improvement, 1),
            "products": summaries,
        }


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="MITHRILForge CLI")
    parser.add_argument("--list", action="store_true", help="List all registered products")
    parser.add_argument("--run", metavar="PRODUCT", help="Run audit for a specific product")
    parser.add_argument("--run-all", action="store_true", help="Run all products")
    parser.add_argument("--summary", action="store_true", help="Show summary of all products")
    parser.add_argument("--format", choices=["json", "summary"], default="summary", help="Output format")
    parser.add_argument("--no-auto-fix", action="store_true", help="Skip auto-fix stage")
    args = parser.parse_args()

    runner = MITHRILRunner()

    if args.list:
        for p in runner.list_products():
            auto_fix = "✓ auto-fix" if p["auto_fix"] else "✗ manual"
            print(f"  {p['name']:<20} {p['path']:<40} auditor={p['auditor_persona']} {auto_fix}")

    elif args.run:
        result = runner.run_product(args.run, format=args.format)
        print(json.dumps(result, indent=2, default=str))

    elif args.run_all:
        results = runner.run_all(format=args.format)
        for r in results:
            if "error" in r:
                print(f"  ✗ {r['product']}: {r['error']}")
            else:
                print(f"  ✓ {r['product']}: score {r['score_before']:.1f}→{r['score_after']:.1f} ({r['improvement_pct']:+.1f}%) fixes={r['fixes_applied']} findings={r['findings_count']}")

    elif args.summary:
        summary = runner.summary()
        print(f"\n=== MITHRILForge Summary ===")
        print(f"  Products:     {summary['products_count']}")
        print(f"  Total findings: {summary['total_findings']}")
        print(f"  Total fixes:   {summary['total_fixes_applied']}")
        print(f"  Avg improvement: {summary['avg_improvement_pct']}%")
        print()
        for p in summary["products"]:
            if "error" in p:
                print(f"  ✗ {p['product']}: {p['error']}")
            else:
                print(f"  ✓ {p['product']:<15} score={p['score_after']:.1f} fixes={p['fixes_applied']} findings={p['findings_count']}")

    else:
        parser.print_help()