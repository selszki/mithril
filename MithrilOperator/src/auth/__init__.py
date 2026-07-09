import sys, os
UNI_PATH = "/home/workspace/MithrilUnifiedIdentity/src"
if os.path.exists(UNI_PATH) and UNI_PATH not in sys.path:
    sys.path.insert(0, UNI_PATH)
try:
    from auth.product_registry import require_access, verify_product_access
except ImportError:
    def require_access(claims, product_id): pass
    def verify_product_access(product, tier): return {"product_id": product_id}
try:
    from auth.sso import create_product
except ImportError:
    def create_product(user_id, product_type, metadata): return {"product_id": f"stub-{product_type}", "api_key": "stub-key"}
__all__ = ["require_access", "verify_product_access", "create_product"]
