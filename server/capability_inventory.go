package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// configuredCapabilityInventory reads metadata only. It deliberately avoids
// ListTools/ListMCP execution records, decrypted credentials, MCP connection
// establishment, filesystem probes in task workspaces, and provider requests.
// An enabled binding is not proof that a tool is in a particular live session.
func (s *Server) configuredCapabilityInventory(ctx context.Context, agentKey, query string) (map[string]any, error) {
	if len(agentKey) > 128 || len(query) > 256 {
		return nil, fmt.Errorf("bounded agent key and query required")
	}
	if s.m == nil || s.m.pg == nil {
		return nil, fmt.Errorf("configuration store unavailable")
	}
	if agentKey == "" {
		agentKey = "worker"
	}
	selected, err := s.m.pg.GetAgentByKey(agentKey)
	if err != nil || selected == nil {
		return nil, fmt.Errorf("configured agent not found")
	}
	visible, err := s.m.pg.AgentVisible(selected.ID, "mcp")
	if err != nil {
		return nil, fmt.Errorf("agent visibility unavailable")
	}
	visibleMCP := make(map[int64]bool, len(visible))
	for _, id := range visible {
		visibleMCP[id] = true
	}
	skills, err := s.m.pg.AgentSkillNames(selected.ID)
	if err != nil {
		return nil, fmt.Errorf("agent skill bindings unavailable")
	}
	if skills == nil {
		skills = []string{}
	}

	// Select only safe metadata columns: custom tool exec specs can contain
	// credentials and must not be decrypted/serialized for discovery.
	rows, err := s.m.pg.QueryContext(ctx, `SELECT key,kind,enabled,agents FROM tools
WHERE ($1='' OR position(lower($1) in lower(key)) > 0) ORDER BY key LIMIT 101`, query)
	if err != nil {
		return nil, fmt.Errorf("tool definitions unavailable")
	}
	tools := make([]map[string]any, 0)
	moreTools := false
	for rows.Next() {
		var key, kind string
		var enabled bool
		var rawAgents []byte
		if err := rows.Scan(&key, &kind, &enabled, &rawAgents); err != nil {
			rows.Close()
			return nil, fmt.Errorf("tool metadata unavailable")
		}
		if len(tools) == 100 {
			moreTools = true
			break
		}
		var agents []string
		if err := json.Unmarshal(rawAgents, &agents); err != nil {
			rows.Close()
			return nil, fmt.Errorf("tool binding metadata unavailable")
		}
		bound := false
		for _, key := range agents {
			if key == agentKey {
				bound = true
				break
			}
		}
		tools = append(tools, map[string]any{
			"key": key, "kind": kind, "enabled": enabled, "bound_to_agent": bound,
			"configured_enabled_binding": enabled && bound && selected.Enabled,
		})
	}
	rowErr := rows.Err()
	rows.Close()
	if rowErr != nil {
		return nil, fmt.Errorf("tool metadata unavailable")
	}

	mcpRows, err := s.m.pg.QueryContext(ctx, `SELECT id,name,transport,enabled,last_connect_ok,
(SELECT count(*) FROM mcp_tools_cache c WHERE c.server_id=m.id)
FROM mcp_servers m ORDER BY id LIMIT 129`)
	if err != nil {
		return nil, fmt.Errorf("MCP metadata unavailable")
	}
	defer mcpRows.Close()
	servers := make([]map[string]any, 0)
	moreMCP := false
	for mcpRows.Next() {
		var id int64
		var name, transport string
		var enabled bool
		var cachedOK sql.NullBool
		var cachedTools int
		if err := mcpRows.Scan(&id, &name, &transport, &enabled, &cachedOK, &cachedTools); err != nil {
			return nil, fmt.Errorf("MCP metadata unavailable")
		}
		if len(servers) == 128 {
			moreMCP = true
			break
		}
		var lastOK any
		if cachedOK.Valid {
			lastOK = cachedOK.Bool
		}
		servers = append(servers, map[string]any{
			"id": id, "name": name, "transport": transport, "enabled": enabled,
			"directly_visible_to_agent": visibleMCP[id],
			"cached_tool_count": cachedTools, "last_recorded_connect_ok": lastOK,
		})
	}
	if err := mcpRows.Err(); err != nil {
		return nil, fmt.Errorf("MCP metadata unavailable")
	}
	return map[string]any{
		"schema": 1, "agent_key": agentKey, "agent_enabled": selected.Enabled,
		"tools": tools, "more_tool_matches": moreTools,
		"mcp_servers": servers, "more_mcp_servers": moreMCP,
		"bound_skill_names": skills, "execution_attempted": false,
		"functional_readiness_verified": false,
		"notes": []string{
			"Metadata only: disabled/unbound tools remain disabled/unbound.",
			"SDK shell/file tools and live schema assembly depend on agent role, task and execution policy.",
			"Skill-gated MCP visibility and cached health do not prove a live connection.",
			"Use the task-shell inventory for actual binary paths; no task process was started here.",
		},
	}, nil
}

func (s *Server) capabilityInventory(w http.ResponseWriter, r *http.Request) {
	result, err := s.configuredCapabilityInventory(r.Context(), r.URL.Query().Get("agent_key"), r.URL.Query().Get("query"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) toolCapabilityInventory() actool.CoreTool {
	return roTool("capability_inventory",
		"Read configured agent/tool bindings, skill names and MCP metadata without running anything or exposing credentials. Use this to distinguish disabled, unbound and missing capabilities before planning. Does not prove executable/service readiness and never enables a tool.",
		objSchema(map[string]any{
			"agent_key": strParam("Configured agent key to inspect; defaults to worker"),
			"query": strParam("Optional case-insensitive substring of a built-in/custom tool key; maximum 100 matching definitions"),
		}),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var args struct {
				AgentKey string `json:"agent_key"`
				Query    string `json:"query"`
			}
			if err := json.Unmarshal(input, &args); err != nil {
				return actool.Errorf("invalid inventory arguments"), nil
			}
			result, err := s.configuredCapabilityInventory(ctx, strings.TrimSpace(args.AgentKey), strings.TrimSpace(args.Query))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(result)
		})
}
