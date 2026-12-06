package agent

import "testing"

func TestDedicatedAnalysisChatsUseOnlyAugmentedDomainTools(t *testing.T) {
	for _, key := range []string{"binary_mobile", "binary_mobile_performance"} {
		if !isOrchestrationChatAgent(key) {
			t.Fatalf("%s must dispatch through its scoped analysis tools", key)
		}
		if got := chatBaseTools(key, t.TempDir()); len(got) != 0 {
			t.Fatalf("%s received shell/file tools instead of compact domain tools", key)
		}
	}
	if isOrchestrationChatAgent("pentest") || isOrchestrationChatAgent("worker") {
		t.Fatal("general red-team agents must retain their execution tool assembly")
	}
}
