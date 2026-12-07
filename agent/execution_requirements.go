package agent

import (
	"fmt"
	"strings"
)

// IntentExecutionRequirements is a planning handoff, not an execution permission,
// a live inventory, or a request to auto-route a worker onto a privileged backend.
// It is stored in the existing intent JSON so the same contract survives resume.
type IntentExecutionRequirements struct {
	Backend             string   `json:"backend"`
	Capabilities        []string `json:"capabilities,omitempty"`
	EvidenceExpectation string   `json:"evidence_expectation"`
	Fallback            string   `json:"fallback,omitempty"`
}

// IntentExecutionRequirementsSchema is shared with the additive existing-tool
// schema migration. Owner descriptions, bindings and other properties survive.
func IntentExecutionRequirementsSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"description": "Optional bounded execution handoff; a backend hint/prerequisite list, NOT availability, automatic routing or an authorization grant. Existing task scope, permissions and deadlines still govern.",
		"additionalProperties": false,
		"properties": map[string]any{
			"backend": map[string]any{"type": "string", "enum": []string{"task-shell", "mcp", "remote-windows", "remote-android", "operator-provisioned"}},
			"capabilities": map[string]any{"type": "array", "maxItems": 16, "items": map[string]any{"type": "string", "maxLength": 128}, "description": "Required tooling/service capabilities; not target powers in the exploitation capability ledger"},
			"evidence_expectation": map[string]any{"type": "string", "maxLength": 1024, "description": "What observable result answers the question and where its actual evidence should be retained"},
			"fallback": map[string]any{"type": "string", "maxLength": 1024, "description": "Alternate approach or specific operator provisioning needed if prerequisites are unavailable"},
		},
		"required": []string{"backend", "evidence_expectation"},
	}
}

func (r *IntentExecutionRequirements) validate() error {
	if r == nil {
		return nil
	}
	switch r.Backend {
	case "task-shell", "mcp", "remote-windows", "remote-android", "operator-provisioned":
	default:
		return fmt.Errorf("execution_requirements.backend must name a supported backend hint")
	}
	if strings.TrimSpace(r.EvidenceExpectation) == "" || len(r.EvidenceExpectation) > 1024 || len(r.Fallback) > 1024 {
		return fmt.Errorf("execution_requirements needs bounded evidence_expectation/fallback (maximum 1024 bytes each)")
	}
	if len(r.Capabilities) > 16 {
		return fmt.Errorf("execution_requirements permits at most 16 capability prerequisites")
	}
	for _, capability := range r.Capabilities {
		if strings.TrimSpace(capability) == "" || len(capability) > 128 {
			return fmt.Errorf("execution_requirements capability names must be nonempty and at most 128 bytes")
		}
	}
	return nil
}
