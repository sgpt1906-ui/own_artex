package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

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
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var agentID int64
	var agentEnabled bool
	if err := s.m.pg.QueryRowContext(ctx, `SELECT id,enabled FROM agents WHERE key=$1`, agentKey).Scan(&agentID, &agentEnabled); err != nil {
		return nil, fmt.Errorf("configured agent not found")
	}
	// Names only, bounded before leaving SQL. Never load skill bodies or
	// credentials merely to explain which definitions are configured.
	skillRows, err := s.m.pg.QueryContext(ctx, `SELECT skill_name FROM agent_skill_visibility
WHERE agent_id=$1 AND enabled ORDER BY skill_name LIMIT 129`, agentID)
	if err != nil {
		return nil, fmt.Errorf("agent skill bindings unavailable")
	}
	skills := make([]string, 0)
	moreSkills := false
	for skillRows.Next() {
		var name string
		if err := skillRows.Scan(&name); err != nil {
			skillRows.Close()
			return nil, fmt.Errorf("agent skill metadata unavailable")
		}
		if len(skills) == 128 {
			moreSkills = true
			break
		}
		skills = append(skills, name)
	}
	skillErr := skillRows.Err()
	skillRows.Close()
	if skillErr != nil {
		return nil, fmt.Errorf("agent skill metadata unavailable")
	}

	// Select only safe metadata columns: custom tool exec specs can contain
	// credentials and must not be decrypted/serialized for discovery.
	rows, err := s.m.pg.QueryContext(ctx, `SELECT key,kind,enabled,COALESCE(agents ? $2,false) FROM tools
WHERE ($1='' OR position(lower($1) in lower(key)) > 0) ORDER BY key LIMIT 101`, query, agentKey)
	if err != nil {
		return nil, fmt.Errorf("tool definitions unavailable")
	}
	tools := make([]map[string]any, 0)
	moreTools := false
	for rows.Next() {
		var key, kind string
		var enabled, bound bool
		if err := rows.Scan(&key, &kind, &enabled, &bound); err != nil {
			rows.Close()
			return nil, fmt.Errorf("tool metadata unavailable")
		}
		if len(tools) == 100 {
			moreTools = true
			break
		}
		tools = append(tools, map[string]any{
			"key": key, "kind": kind, "enabled": enabled, "bound_to_agent": bound,
			"configured_enabled_binding": enabled && bound && agentEnabled,
		})
	}
	rowErr := rows.Err()
	rows.Close()
	if rowErr != nil {
		return nil, fmt.Errorf("tool metadata unavailable")
	}

	mcpRows, err := s.m.pg.QueryContext(ctx, `SELECT id,name,transport,enabled,last_connect_ok,
(SELECT count(*) FROM mcp_tools_cache c WHERE c.server_id=m.id),
EXISTS(SELECT 1 FROM agent_visibility v WHERE v.agent_id=$1 AND v.resource_kind='mcp'
AND v.resource_id=m.id AND v.enabled)
FROM mcp_servers m ORDER BY id LIMIT 129`, agentID)
	if err != nil {
		return nil, fmt.Errorf("MCP metadata unavailable")
	}
	defer mcpRows.Close()
	servers := make([]map[string]any, 0)
	moreMCP := false
	for mcpRows.Next() {
		var id int64
		var name, transport string
		var enabled, directlyVisible bool
		var cachedOK sql.NullBool
		var cachedTools int
		if err := mcpRows.Scan(&id, &name, &transport, &enabled, &cachedOK, &cachedTools, &directlyVisible); err != nil {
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
			"directly_visible_to_agent": directlyVisible,
			"cached_tool_count": cachedTools, "last_recorded_connect_ok": lastOK,
		})
	}
	if err := mcpRows.Err(); err != nil {
		return nil, fmt.Errorf("MCP metadata unavailable")
	}
	return map[string]any{
		"schema": 1, "agent_key": agentKey, "agent_enabled": agentEnabled,
		"observed_at": time.Now().UTC().Format(time.RFC3339),
		"tools": tools, "more_tool_matches": moreTools,
		"mcp_servers": servers, "more_mcp_servers": moreMCP,
		"bound_skill_names": skills, "more_bound_skills": moreSkills, "execution_attempted": false,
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
	w.Header().Set("Cache-Control", "no-store")
	result, err := s.configuredCapabilityInventory(r.Context(), r.URL.Query().Get("agent_key"), r.URL.Query().Get("query"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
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
