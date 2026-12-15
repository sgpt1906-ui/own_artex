package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

// The snapshot must be serializable and must not add fields. Password masking
// itself is config.Redact's contract, covered by config/config_test.go;
// cmd/artex only passes its result through to the log line.
func TestConfigSnapshotSerializesRedactedDSN(t *testing.T) {
	redacted := "postgres://artex:***@localhost:5432/artex?sslmode=disable"
	s := configSnapshot{
		Version:         "test",
		ConfigFileFound: true,
		PGDSN:           redacted,
		PGDSNSource:     "environment variable ARTEX_PG_DSN",
		TrustedProxies:  []string{},
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	out := string(b)
	if !strings.Contains(out, `"pg_dsn":"`+redacted+`"`) {
		t.Fatalf("snapshot did not serialize the redacted DSN: %s", out)
	}
}

// The shutdown cause must survive the parent context being cancelled first;
// losing it would drop the diagnostic on every graceful stop.
func TestShutdownContextPreservesNamedCause(t *testing.T) {
	signalCtx, signalCancel := context.WithCancel(context.Background())
	ctx, shutdown := shutdownContext(signalCtx)
	defer shutdown(nil)
	signalCancel()
	<-ctx.Done()
	if code, _, _, ok := agent.AbortReason(ctx); !ok || code != "shutdown" {
		t.Fatalf("code=%q ok=%v, want shutdown", code, ok)
	}
}

func TestHermesEnabledEnvironmentIsOptInAndStrict(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  bool
	}{
		{value: "", want: false},
		{value: "0", want: false},
		{value: "1", want: true},
	} {
		t.Setenv("ARTEX_HERMES_ENABLED", tc.value)
		got, err := hermesEnabledFromEnv()
		if err != nil || got != tc.want {
			t.Errorf("ARTEX_HERMES_ENABLED=%q: got %v, err %v; want %v", tc.value, got, err, tc.want)
		}
	}
	for _, value := range []string{"true", "false", "yes", "2", " 1 "} {
		t.Setenv("ARTEX_HERMES_ENABLED", value)
		if _, err := hermesEnabledFromEnv(); err == nil {
			t.Errorf("ARTEX_HERMES_ENABLED=%q accepted; want a configuration error", value)
		}
	}
}
