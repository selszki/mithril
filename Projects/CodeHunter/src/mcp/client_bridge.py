#!/usr/bin/env python3
"""
MCP Client Bridge — CodeHunter
Bridges external MCP clients (Claude Code, Gemini CLI, etc.) to the CodeHunter MCP server.
Handles protocol translation and credential management.
"""
import os, json, sys, asyncio

class MCPBridge:
    def __init__(self, server_path=None):
        self.server_path = server_path or os.environ.get("CODEHUNTER_MCP_SERVER", "python3 -m src.mcp.vuln_intel_server")
        self.proc = None
    
    def start(self):
        import subprocess
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "src.mcp.vuln_intel_server"],
            cwd="/home/workspace/Projects/CodeHunter",
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, "MYSQL_HOST": os.environ.get("MYSQL_HOST",""), "MYSQL_USER": os.environ.get("MYSQL_USER",""), "MYSQL_PASSWORD": os.environ.get("MYSQL_PASSWORD",""), "MYSQL_DATABASE": os.environ.get("MYSQL_DATABASE","codehunter")},
        )
        # Send initialize
        init_req = {"jsonrpc": "2.0", "id": "init-1", "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "codehunter-bridge", "version": "0.1.0"}}}
        self.proc.stdin.write((json.dumps(init_req) + "\n").encode())
        self.proc.stdin.flush()
        resp = json.loads(self.proc.stdout.readline())
        print(f"[MCP Bridge] Connected: {resp}", file=sys.stderr)
        return self
    
    def call_tool(self, name, arguments=None):
        arguments = arguments or {}
        req = {"jsonrpc": "2.0", "id": f"call-{name}", "method": "tools/call", "params": {"name": name, "arguments": arguments}}
        self.proc.stdin.write((json.dumps(req) + "\n").encode())
        self.proc.stdin.flush()
        resp = json.loads(self.proc.stdout.readline())
        return resp.get("result", resp.get("error", {}))
    
    def list_tools(self):
        req = {"jsonrpc": "2.0", "id": "list-1", "method": "tools/list", "params": {}}
        self.proc.stdin.write((json.dumps(req) + "\n").encode())
        self.proc.stdin.flush()
        resp = json.loads(self.proc.stdout.readline())
        return resp.get("result", {}).get("tools", [])
    
    def stop(self):
        if self.proc:
            self.proc.terminate()
            self.proc.wait()

def main():
    bridge = MCPBridge()
    bridge.start()
    tools = bridge.list_tools()
    print(f"Available tools ({len(tools)}):")
    for t in tools:
        print(f"  - {t['name']}: {t['description']}")
    
    # Demo call
    result = bridge.call_tool("cve_lookup", {"cve_id": "CVE-2024-1234"})
    print(f"\nDemo cve_lookup: {result}")
    bridge.stop()

if __name__ == "__main__":
    main()
