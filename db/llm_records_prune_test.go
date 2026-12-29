package db

import (
	"testing"
	"time"
)

// Retention pruning keeps only the last day of full call records. Rows are
// seeded with explicit timestamps; the two older than the cutoff must go,
// the recent one stays, and a second sweep is a no-op.
func TestPruneLLMRecordsOlderThan(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	const marker = "prune-retention-test"
	if _, err := d.Exec(`DELETE FROM llm_records WHERE model = $1`, marker); err != nil {
		t.Fatalf("seed cleanup: %v", err)
	}
	defer func() {
		if _, err := d.Exec(`DELETE FROM llm_records WHERE model = $1`, marker); err != nil {
			t.Logf("cleanup: %v", err)
		}
	}()
	if _, err := d.Exec(`
INSERT INTO llm_records(model, ts) VALUES
  ($1, now() - interval '25 hours'),
  ($1, now() - interval '25 hours'),
  ($1, now() - interval '1 hour')`, marker); err != nil {
		t.Fatalf("seed: %v", err)
	}

	n, err := d.PruneLLMRecordsOlderThan(time.Now().Add(-24 * time.Hour))
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	if n != 2 {
		t.Fatalf("prune deleted %d rows, want 2", n)
	}
	var remaining int
	if err := d.QueryRow(`SELECT COUNT(*) FROM llm_records WHERE model = $1`, marker).Scan(&remaining); err != nil {
		t.Fatalf("count: %v", err)
	}
	if remaining != 1 {
		t.Fatalf("remaining rows = %d, want 1", remaining)
	}
	n, err = d.PruneLLMRecordsOlderThan(time.Now().Add(-24 * time.Hour))
	if err != nil {
		t.Fatalf("second prune: %v", err)
	}
	if n != 0 {
		t.Fatalf("second prune deleted %d rows, want 0", n)
	}
}
