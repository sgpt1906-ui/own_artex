package server

import "testing"

// The status list drives the "pooling order" strip in the UI, so it has to match the
// order PoolProfiles actually runs: active first, then priority DESC, then id ASC
// (input arrives id-ordered, so equal priorities must keep their relative order).
func TestSortPoolStatusMatchesChainOrder(t *testing.T) {
	t.Parallel()
	in := []LLMPoolMemberStatus{
		{ProfileID: "1", Name: "low", Priority: 0},
		{ProfileID: "2", Name: "active", Priority: 0, Active: true},
		{ProfileID: "3", Name: "high", Priority: 10},
		{ProfileID: "4", Name: "mid-a", Priority: 5},
		{ProfileID: "5", Name: "mid-b", Priority: 5},
	}
	sortPoolStatus(in)

	want := []string{"active", "high", "mid-a", "mid-b", "low"}
	for i, w := range want {
		if in[i].Name != w {
			got := make([]string, len(in))
			for j, m := range in {
				got[j] = m.Name
			}
			t.Fatalf("order = %v, want %v", got, want)
		}
	}
}

// An exclusive binding must never be pool-wrapped, whatever the global
// switches say: that is what keeps e.g. the Arena planner on its own gateway
// instead of silently failing over to other providers when the gateway is down.
// Non-exclusive bindings keep the documented rule (both switches required).
func TestBindingPoolWrapsExclusiveVeto(t *testing.T) {
	t.Parallel()
	cases := []struct {
		poolEnabled, bindFallback, exclusive bool
		want                                 bool
	}{
		{false, false, false, false},
		{true, false, false, false},
		{false, true, false, false},
		{true, true, false, true},
		{false, false, true, false},
		{true, false, true, false},
		{false, true, true, false},
		{true, true, true, false},
	}
	for _, tc := range cases {
		if got := bindingPoolWraps(tc.poolEnabled, tc.bindFallback, tc.exclusive); got != tc.want {
			t.Fatalf("bindingPoolWraps(%v, %v, %v) = %v, want %v",
				tc.poolEnabled, tc.bindFallback, tc.exclusive, got, tc.want)
		}
	}
}

// The active profile heads the chain no matter how low its own priority is —
// that's the documented precedence, and the UI must not imply otherwise.
func TestActiveProfileHeadsStatusList(t *testing.T) {
	t.Parallel()
	in := []LLMPoolMemberStatus{
		{ProfileID: "1", Name: "loud", Priority: 999},
		{ProfileID: "2", Name: "active", Priority: -5, Active: true},
	}
	sortPoolStatus(in)
	if in[0].Name != "active" {
		t.Fatalf("head = %q, want the active profile regardless of priority", in[0].Name)
	}
}
