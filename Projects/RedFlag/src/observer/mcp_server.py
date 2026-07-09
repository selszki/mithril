#!/usr/bin/env python3
"""
RedFlag MCP Server — Model Context Protocol interface for agent monitoring.
Provides stdio-based MCP interface so coding agents can connect and submit code for review.
"""
import os, sys, json
from typing import Optional
from dataclasses import asdict

# MCP Protocol Types
class MCPMessageType:
    INITIALIZE = "initialize"
    TOOLS_LIST = "list_tools"
    TOOL_CALL = "call_tool"
    NOTIFICATION = "notification"


def _read_json() -> dict:
    return json.loads(sys.stdin.readline().strip())


def _write_json(resp: dict) -> None:
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()


class MCPServer:
    """
    JSON-RPC over stdio MCP server.
    Implements the base protocol; tool handlers delegate to RedFlag services.
    """

    def __init__(self):
        self.tools = {
            "redflag.submit_code": self._submit_code,
            "redflag.get_review_result": self._get_result,
            "redflag.register_agent": self._register_agent,
            "redflag.agent_heartbeat": self._agent_heartbeat,
            "redflag.get_agent_status": self._get_agent,
            "redflag.list_agents": self._list_agents,
            "redflag.get_reference_stats": self._get_ref_stats,
        }
        self.initialized = False

    def run(self) -> None:
        """Main loop — read JSON-RPC messages from stdin, write responses to stdout."""
        while True:
            try:
                msg = _read_json()
                self._handle(msg)
            except EOFError:
                break
            except Exception as e:
                _write_json({
                    "jsonrpc": "2.0",
                    "error": {"code": -32603, "message": str(e)},
                    "id": None,
                })

    def _handle(self, msg: dict) -> None:
        method = msg.get("method", "")
        msg_id = msg.get("id")
        params = msg.get("params", {})

        if method == "initialize":
            self.initialized = True
            _write_json({
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {
                        "name": "redflag-agent-observer",
                        "version": "0.1.0",
                    },
                },
            })

        elif method == "tools/list":
            _write_json({
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "tools": [
                        {
                            "name": name,
                            "description": self._tool_description(name),
                            "inputSchema": self._tool_schema(name),
                        }
                        for name in self.tools
                    ],
                },
            })

        elif method == "tools/call":
            tool_name = params.get("name", "")
            arguments = params.get("arguments", {})
            if tool_name in self.tools:
                try:
                    result = self.tools[tool_name](arguments)
                    _write_json({
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {"content": [{"type": "text", "text": json.dumps(result)}]},
                    })
                except Exception as e:
                    _write_json({
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "error": {"code": -32603, "message": str(e)},
                    })
            else:
                _write_json({
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32602, "message": f"Unknown tool: {tool_name}"},
                })

        else:
            _write_json({
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            })

    def _tool_description(self, name: str) -> str:
        descriptions = {
            "redflag.submit_code": "Submit agent code for review against reference patterns. Returns a job_id for later retrieval.",
            "redflag.get_review_result": "Retrieve the result of a code review job by job_id.",
            "redflag.register_agent": "Register a new autonomous coding agent with RedFlag.",
            "redflag.agent_heartbeat": "Send a heartbeat to keep the agent registration alive.",
            "redflag.get_agent_status": "Get the status and details of a registered agent.",
            "redflag.list_agents": "List all registered agents.",
            "redflag.get_reference_stats": "Get reference database statistics (pattern counts by language/type).",
        }
        return descriptions.get(name, "")

    def _tool_schema(self, name: str) -> dict:
        schemas = {
            "redflag.submit_code": {
                "type": "object",
                "properties": {
                    "agent_id": {"type": "string"},
                    "code": {"type": "string"},
                    "language": {"type": "string"},
                    "file_path": {"type": "string"},
                    "commit_hash": {"type": "string"},
                },
                "required": ["agent_id", "code", "language", "file_path"],
            },
            "redflag.get_review_result": {
                "type": "object",
                "properties": {"job_id": {"type": "string"}},
                "required": ["job_id"],
            },
            "redflag.register_agent": {
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "owner_email": {"type": "string"},
                    "language": {"type": "string"},
                    "framework": {"type": "string"},
                    "capabilities": {"type": "array", "items": {"type": "string"}},
                    "tags": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["name", "owner_email", "language"],
            },
            "redflag.agent_heartbeat": {
                "type": "object",
                "properties": {
                    "agent_id": {"type": "string"},
                    "status": {"type": "string", "enum": ["active", "dormant", "suspended"]},
                    "active_task": {"type": "string"},
                },
                "required": ["agent_id"],
            },
            "redflag.get_agent_status": {
                "type": "object",
                "properties": {"agent_id": {"type": "string"}},
                "required": ["agent_id"],
            },
            "redflag.list_agents": {
                "type": "object",
                "properties": {"status": {"type": "string", "enum": ["active", "dormant", "suspended", "revoked"]}},
            },
            "redflag.get_reference_stats": {"type": "object", "properties": {}},
        }
        return schemas.get(name, {})

    def _submit_code(self, args: dict) -> dict:
        from models import CodeSubmission
        from codereview.review_engine import ReviewEngine

        submission = CodeSubmission(
            agent_id=args["agent_id"],
            code=args["code"],
            language=args["language"],
            file_path=args["file_path"],
            commit_hash=args.get("commit_hash"),
        )
        engine = ReviewEngine()
        job = engine.submit(submission)
        return {"job_id": job.id, "status": job.status, "submitted_at": job.submitted_at.isoformat()}

    def _get_result(self, args: dict) -> dict:
        from codereview.review_engine import ReviewEngine
        engine = ReviewEngine()
        result = engine.get_result(args["job_id"])
        if result:
            return asdict(result)
        return {"error": "Job not found or still processing"}

    def _register_agent(self, args: dict) -> dict:
        from models import AgentRegisterRequest, AgentStatus
        from agent_registry import register_agent

        req = AgentRegisterRequest(
            name=args["name"],
            owner_email=args["owner_email"],
            language=args["language"],
            framework=args.get("framework"),
            capabilities=args.get("capabilities", []),
            tags=args.get("tags", []),
            review_threshold=args.get("review_threshold", 60.0),
        )
        agent = register_agent(req)
        return asdict(agent)

    def _agent_heartbeat(self, args: dict) -> dict:
        from agent_registry import update_heartbeat, AgentStatus
        ok = update_heartbeat(args["agent_id"], AgentStatus.ACTIVE, args.get("active_task"))
        return {"ok": ok, "agent_id": args["agent_id"]}

    def _get_agent(self, args: dict) -> dict:
        from agent_registry import get_agent
        agent = get_agent(args["agent_id"])
        return asdict(agent) if agent else {"error": "Agent not found"}

    def _list_agents(self, args: dict) -> dict:
        from agent_registry import list_agents
        from models import AgentStatus
        status = AgentStatus(args["status"]) if args.get("status") else None
        agents = list_agents(status)
        return {"agents": [asdict(a) for a in agents], "count": len(agents)}

    def _get_ref_stats(self, args: dict) -> dict:
        from codereview.reference_db.chroma_store import ChromaStore
        store = ChromaStore()
        return store.get_stats()


if __name__ == "__main__":
    server = MCPServer()
    server.run()