#!/usr/bin/env python3
"""Register the labs MCP server in ARTEX with discovery-before-visibility checks."""
from __future__ import annotations

NAME = "labs"
TOOLS = {
    "lab_capabilities",
    "lab_start",
    "lab_exec",
    "lab_status",
    "lab_upload",
    "lab_download",
    "lab_checkpoint",
    "lab_stop",
    "lab_rebuild",
}
SPEC = {
    "name": NAME,
    "transport": "stdio",
    "command": "python3",
    "args": ["-B", "/app/lab/mcp_server.py"],
    "env": {},
    "url": "",
    "enabled": True,
    "insecure": False,
    "timeout_seconds": 120,
}
AGENTS = ("pentest", "planner", "worker")


class RegistrationError(Exception):
    pass


def register_labs(request, token):
    def api(method, path, body=None):
        return request(method, path, body, token=token, timeout=65)[1]

    servers = api("GET", "/api/mcp").get("servers", [])
    matches = [row for row in servers if row.get("name") == NAME]
    if len(matches) > 1:
        def _matches_spec(row: dict) -> bool:
            for key in ("transport", "command", "args", "env", "url", "insecure"):
                default = {} if key == "env" else "" if key == "url" else None
                if row.get(key, default) != SPEC[key]:
                    return False
            return True
        valid = [r for r in matches if _matches_spec(r) and r.get("enabled")]
        pool = valid or [r for r in matches if _matches_spec(r)]
        if not pool:
            raise RegistrationError("Ambiguous labs MCP registration; manual review required")
        pool.sort(key=lambda r: int(r.get("id") or 0))
        keep = pool[-1]
        for row in matches:
            if row.get("id") == keep.get("id") or not row.get("enabled"):
                continue
            payload = {
                "id": int(row.get("id")),
                "name": row.get("name", NAME),
                "transport": row.get("transport", SPEC["transport"]),
                "command": row.get("command") or "",
                "args": row.get("args") or [],
                "env": row.get("env") or {},
                "url": row.get("url") or "",
                "enabled": False,
                "insecure": bool(row.get("insecure", False)),
                "timeout_seconds": int(row.get("timeout_seconds") or 120),
            }
            api("POST", "/api/mcp", payload)
        matches = [keep]
    created = False
    if matches:
        row = matches[0]
        for key in ("transport", "command", "args", "env", "url", "insecure"):
            default = {} if key == "env" else "" if key == "url" else None
            if row.get(key, default) != SPEC[key]:
                raise RegistrationError("Existing labs MCP differs from trusted specification; not overwritten")
        identity = row.get("id")
        if type(identity) is not int or identity <= 0:
            raise RegistrationError("Invalid labs MCP identity")
        if not row.get("enabled"):
            raise RegistrationError("Labs MCP is disabled; explicit owner review required")
    else:
        identity = api("POST", "/api/mcp", dict(SPEC)).get("id")
        created = True
        if type(identity) is not int or identity <= 0:
            raise RegistrationError("Invalid created labs MCP identity")
    try:
        result = api("POST", "/api/mcp/" + str(identity) + "/refresh", {})
        names = {item.get("name") for item in result.get("tools", [])}
        expected = {"mcp__" + NAME + "__" + name for name in TOOLS}
        if names != expected:
            raise RegistrationError(f"Labs MCP discovery mismatch: got {sorted(names)}")
    except Exception:
        if created:
            try:
                api("POST", "/api/mcp", {**SPEC, "id": identity, "enabled": False})
            except Exception:
                pass
        raise RegistrationError("Labs MCP discovery failed; no agent bindings added") from None
    for agent in AGENTS:
        path = "/api/agents/" + agent + "/visibility"
        visibility = api("GET", path)
        current = visibility.get("mcp") or []
        skills = visibility.get("skill") or []
        if not isinstance(current, list) or any(type(v) is not int for v in current) or not isinstance(skills, list):
            raise RegistrationError("Invalid existing agent visibility")
        desired = list(dict.fromkeys([*current, identity]))
        if desired != current:
            api("PUT", path, {"mcp": desired, "skill": skills})
        verified = api("GET", path)
        if sorted(verified.get("mcp") or []) != sorted(desired) or (verified.get("skill") or []) != skills:
            raise RegistrationError("Labs MCP binding verification failed")
    return {"registered": True, "mcp_id": identity, "tools": len(TOOLS)}
