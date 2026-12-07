package server

import (
	"context"
	_ "embed"
	"encoding/json"
	"net/http"
	"os/exec"
	"strings"

	"github.com/Autumn-27/artex/agent"
	actool "github.com/Autumn-27/norma/tool"
)

// One catalog is embedded here and copied into execution images for the CLI.
// This endpoint is descriptive only: it never runs a tool or package manager.
//go:embed capabilities/catalog.json
var capabilityCatalogJSON []byte

func (s *Server) capabilityCatalog(w http.ResponseWriter, r *http.Request) {
	_, err := exec.LookPath("artex-toolbox")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"schema":                        1,
		"catalog":                       json.RawMessage(capabilityCatalogJSON),
		"builtin_tool_definitions":      len(agent.BuiltinToolSeeds()),
		"control_plane_cli_packaged":    err == nil,
		"execution_plane":               "existing authorized task shell",
		"task_inventory_observed":       false,
		"functional_readiness_verified": false,
		"server_side_installation":      false,
		"required_skill":                "tool-acquisition",
		"status_note":                   "Catalog entries are discovery hints, not installed/readiness claims. Inventory belongs in the task execution environment.",
	})
}

// Auto can reason about acquisition without gaining a shell or installer.
func (s *Server) toolCapabilityCatalog() actool.CoreTool {
	return roTool("capability_catalog",
		"Search the curated tool/capability discovery catalog (definitions only, no execution or network). Use relevant MCP/skills first. For missing CLIs, delegate task-local artex-toolbox acquisition to an authorized shell-capable worker; do not install on the control plane. A match is not installed-tool readiness.",
		objSchema(map[string]any{
			"query": strParam("Optional capability/tool keyword; empty returns the first catalog entries"),
		}),
		func(_ context.Context, input json.RawMessage) (actool.Result, error) {
			var args struct {
				Query string `json:"query"`
			}
			if err := json.Unmarshal(input, &args); err != nil {
				return actool.Errorf("invalid capability query"), nil
			}
			if len(args.Query) > 256 {
				return actool.Errorf("capability query is too long"), nil
			}
			var catalog struct {
				Tools []json.RawMessage `json:"tools"`
			}
			if err := json.Unmarshal(capabilityCatalogJSON, &catalog); err != nil {
				return actool.Errorf("capability catalog unavailable"), nil
			}
			query := strings.ToLower(strings.TrimSpace(args.Query))
			matches := make([]json.RawMessage, 0, 8)
			more := false
			for _, item := range catalog.Tools {
				if query != "" && !strings.Contains(strings.ToLower(string(item)), query) {
					continue
				}
				if len(matches) == 8 {
					more = true
					break
				}
				matches = append(matches, item)
			}
			return jsonResult(map[string]any{
				"matches": matches, "more_matches": more,
				"execution_attempted": false, "functional_readiness_verified": false,
				"next_step": "Refine query or delegate task-shell inventory/acquisition; catalog names alone are not availability evidence.",
			})
		})
}
