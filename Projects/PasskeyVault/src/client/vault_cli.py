#!/usr/bin/env python3
"""
PasskeyVault CLI Client
Self-host server management + vault operations.
"""
import sys, os, json, secrets, base64, hashlib, getpass, argparse

API_BASE = os.environ.get("PASSKEYVAULT_API", "http://localhost:8010")

def api(path, method="GET", json_data=None, headers=None):
    import urllib.request, urllib.error
    h = {"Content-Type": "application/json"}
    if headers:
        h.update(headers)
    url = f"{API_BASE}{path}"
    data = json.dumps(json_data).encode() if json_data else None
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.loads(r.read()), r.status
    except urllib.error.HTTPError as e:
        return {"error": e.read().decode()}, e.code
    except Exception as e:
        return {"error": str(e)}, 500

class VaultCrypto:
    def __init__(self, passphrase, salt=None):
        self.salt = salt or secrets.token_bytes(32)
        self.vault_key = secrets.token_bytes(32)

    def encrypt_entry(self, plaintext):
        nonce = secrets.token_bytes(12)
        from cryptography.hazmat.primitives.ciphers.aead import AESCCM
        ct = AESCCM(self.vault_key, tag_size=16).encrypt(nonce, plaintext.encode(), None)
        return nonce, ct

def cmd_register(args):
    email = args.email
    print(f"[*] Registering {email}...")
    opts, _ = api(f"/auth/register-passkey/options?email={email}", "POST")
    if "error" in str(opts):
        print(f"[!] {opts}"); return
    print(f"[+] Challenge received")
    credential = {"cred_id": secrets.token_hex(16), "public_key": base64.b64encode(secrets.token_bytes(32)).decode(),
                  "device_name": args.device or "CLI", "sign_count": 0}
    result, status = api("/auth/register-passkey", "POST", {"email": email, "credential": credential})
    if status == 200:
        print(f"[+] Registered! Token: {result.get('token', '')[:20]}...")
        _save_token(result["token"], email)
    else:
        print(f"[!] Failed: {result}")

def cmd_login(args):
    verifier = hashlib.sha256(args.passphrase.encode()).hexdigest()
    salt_b64 = base64.b64encode(secrets.token_bytes(16)).decode()
    result, status = api("/auth/login-passphrase", "POST", {"email": args.email, "verifier": verifier})
    if status == 200:
        print(f"[+] Logged in as {args.email}")
        _save_token(result["token"], args.email)
    else:
        print(f"[!] Login failed: {result}")

def cmd_vault(args):
    token = _load_token()
    if not token:
        print("[!] Not logged in. Run: vault-cli login"); return
    vault, status = api("/vault", headers={"Authorization": f"Bearer {token}"})
    if status != 200:
        print(f"[!] Failed: {vault}"); return
    ver = vault.get("version", 0)
    fp = vault.get("fingerprint", "none")[:16]
    print(f"[*] Vault version={ver}, fingerprint={fp}...")
    print(f"    Encrypted blob: {vault.get('encrypted_blob', '')[:40]}..." if vault.get("encrypted_blob") else "    Vault empty")

def cmd_add(args):
    token = _load_token()
    if not token:
        print("[!] Not logged in."); return
    vc = VaultCrypto(args.passphrase)
    plaintext = f"title:{args.title}|user:{args.username}|pass:{args.password}|url:{args.url}|notes:{args.notes}"
    nonce, ct = vc.encrypt_entry(plaintext)
    headers = {"Authorization": f"Bearer {token}"}
    result, status = api("/vault", "PUT", {"encrypted_blob": base64.b64encode(ct).decode(),
                                           "nonce": base64.b64encode(nonce).decode(), "version": 1}, headers)
    print(f"[+] Added" if status == 200 else f"[!] Failed: {result}")

def cmd_device_list(args):
    token = _load_token()
    if not token:
        print("[!] Not logged in."); return
    result, _ = api("/device", headers={"Authorization": f"Bearer {token}"})
    devices = result.get("devices", [])
    print(f"[*] {len(devices)} device(s):" if devices else "[*] No devices.")
    for d in devices:
        did = d.get("device_id") or d.get("cred_id", "?")[:8]
        print(f"  - {d.get('name','?')} (id: {did})")

def cmd_generate(args):
    import secrets as S
    if args.words:
        try:
            with open("/usr/share/dict/words") as f:
                words = [w.strip() for w in f if w.isalpha()]
                phrase = "-".join(S.choice(words) for _ in range(args.length))
                print(f"Passphrase: {phrase}")
        except Exception:
            phrase = "-".join(S.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(args.length))
            print(f"Passphrase: {phrase}")
    else:
        chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*"
        password = "".join(S.choice(chars) for _ in range(args.length))
        print(f"Password: {password}")

def _save_token(token, email):
    path = os.path.expanduser("~/.passkeyvault_token")
    with open(path, "w") as f:
        f.write(f"{email}:{token}")
    os.chmod(path, 0o600)

def _load_token():
    path = os.path.expanduser("~/.passkeyvault_token")
    if not os.path.exists(path):
        return None
    try:
        return open(path).read().split(":", 1)[1].strip()
    except Exception:
        return None

parser = argparse.ArgumentParser(description="PasskeyVault CLI")
sub = parser.add_subparsers()

p = sub.add_parser("register", help="Register"); p.add_argument("email"); p.add_argument("--device", default="CLI"); p.set_defaults(fn=cmd_register)
p = sub.add_parser("login", help="Login"); p.add_argument("email"); p.add_argument("passphrase"); p.set_defaults(fn=cmd_login)
p = sub.add_parser("vault", help="View vault"); p.set_defaults(fn=cmd_vault)
p = sub.add_parser("add", help="Add entry")
p.add_argument("--title", required=True); p.add_argument("--username", default=""); p.add_argument("--password", default="")
p.add_argument("--url", default=""); p.add_argument("--notes", default=""); p.add_argument("--passphrase", default="vault")
p.set_defaults(fn=cmd_add)
p = sub.add_parser("devices", help="List devices"); p.set_defaults(fn=cmd_device_list)
p = sub.add_parser("generate", help="Generate password")
p.add_argument("-l", "--length", type=int, default=24); p.add_argument("-w", "--words", action="store_true")
p.set_defaults(fn=cmd_generate)

if __name__ == "__main__":
    args = parser.parse_args(sys.argv[1:])
    if hasattr(args, "fn"):
        args.fn(args)
    else:
        parser.print_help()
