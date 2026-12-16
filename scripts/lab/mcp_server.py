#!/usr/bin/env python3
"""stdio MCP server exposing the persistent analysis labs (Artex-Lab + Drive)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import labctl  # noqa: E402

TOOLS = [
    {
        "name": "lab_capabilities",
        "description": "Report available analysis labs (static, android, windows), repo and Drive remote.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "lab_start",
        "description": "Start a persistent analysis lab session. lab one of static|android|windows; optionally upload local files.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "lab": {"type": "string", "enum": ["static", "android", "windows"]},
                "minutes": {"type": "integer", "minimum": 1, "maximum": 330},
                "files": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["lab"],
            "additionalProperties": False,
        },
    },
    {
        "name": "lab_exec",
        "description": "Run a bash command inside the session lab container and return stdout/stderr/exit.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string"},
                "command": {"type": "string"},
                "timeout_s": {"type": "integer", "minimum": 1, "maximum": 1800},
            },
            "required": ["session_id", "command"],
            "additionalProperties": False,
        },
    },
    {
        "name": "lab_status",
        "description": "Read the lab session lifecycle status (pending/starting/ready/running/done/failed).",
        "inputSchema": {
            "type": "object",
            "properties": {"session_id": {"type": "string"}},
            "required": ["session_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "lab_upload",
        "description": "Upload a local file into the lab session input directory (readable at /input/<name> in the lab).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string"},
                "local_path": {"type": "string"},
                "remote_name": {"type": "string"},
            },
            "required": ["session_id", "local_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "lab_download",
        "description": "Download a file from the lab container (relative to /session) via base64; max 10 MB.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string"},
                "remote_path": {"type": "string"},
                "local_path": {"type": "string"},
            },
            "required": ["session_id", "remote_path", "local_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "lab_checkpoint",
        "description": "Ask the lab to save its persistent /state archive to Google Drive now.",
        "inputSchema": {
            "type": "object",
            "properties": {"session_id": {"type": "string"}},
            "required": ["session_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "lab_stop",
        "description": "Stop the lab session cleanly; it saves state before exiting.",
        "inputSchema": {
            "type": "object",
            "properties": {"session_id": {"type": "string"}},
            "required": ["session_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "lab_rebuild",
        "description": "Dispatch the lab image build workflow (static|android|windows|all).",
        "inputSchema": {
            "type": "object",
            "properties": {"lab": {"type": "string", "enum": ["static", "android", "windows", "all"]}},
            "required": ["lab"],
            "additionalProperties": False,
        },
    },
]

TOOL_NAMES = {t["name"] for t in TOOLS}


def dispatch(name: str, arguments: dict):
    if name == "lab_capabilities":
        return labctl.capabilities()
    if name == "lab_start":
        return labctl.start(arguments["lab"], int(arguments.get("minutes", 330)), arguments.get("files"))
    if name == "lab_exec":
        return labctl.exec_cmd(arguments["session_id"], arguments["command"], int(arguments.get("timeout_s", 120)))
    if name == "lab_status":
        return labctl.status(arguments["session_id"])
    if name == "lab_upload":
        return labctl.upload(arguments["session_id"], arguments["local_path"], arguments.get("remote_name"))
    if name == "lab_download":
        return labctl.download_file(arguments["session_id"], arguments["remote_path"], arguments["local_path"])
    if name == "lab_checkpoint":
        return labctl.checkpoint(arguments["session_id"])
    if name == "lab_stop":
        return labctl.stop(arguments["session_id"])
    if name == "lab_rebuild":
        return labctl.rebuild(arguments.get("lab", "all"))
    raise ValueError("unknown tool")


def handle(request):
    if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid request"}}
    if "id" not in request:
        return None
    identity = request["id"]
    if not isinstance(identity, (str, int)) or isinstance(identity, bool):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid request ID"}}

    def reply(result):
        return {"jsonrpc": "2.0", "id": identity, "result": result}

    method = request.get("method")
    if method == "initialize":
        return reply(
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "artex-labs", "version": "1.0.0"},
            }
        )
    if method == "ping":
        return reply({})
    if method == "tools/list":
        return reply({"tools": TOOLS})
    if method != "tools/call":
        return {"jsonrpc": "2.0", "id": identity, "error": {"code": -32601, "message": "Method not found"}}
    params = request.get("params", {})
    try:
        if not isinstance(params, dict) or set(params) - {"name", "arguments"}:
            raise ValueError("invalid tool call")
        name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(arguments, dict):
            raise ValueError("invalid arguments")
        if name not in TOOL_NAMES:
            raise ValueError("unknown tool")
        result = dispatch(name, arguments)
        return reply({"content": [{"type": "text", "text": json.dumps(result)}], "isError": False})
    except Exception as exc:
        return reply({"content": [{"type": "text", "text": f"Lab operation failed: {exc}"}], "isError": True})


def main():
    while True:
        line = sys.stdin.buffer.readline(65537)
        if not line:
            break
        if len(line) > 65536:
            raise SystemExit("MCP request exceeds message limit")
        try:
            request = json.loads(line)
            result = handle(request)
        except (ValueError, UnicodeError, RecursionError):
            result = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
        if result is not None:
            print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
