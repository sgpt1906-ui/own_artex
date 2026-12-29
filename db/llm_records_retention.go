package db

import "time"

// LLMRecordsRetention bounds how long full LLM call records are kept. The
// table stores the complete request/response bodies of every recorded call
// (a gated debug feature — see llm_usage.go), and each tool-loop iteration
// re-records the whole conversation history, so without a bound it grows
// far beyond every operational table combined and inflates each dump.
const LLMRecordsRetention = 24 * time.Hour

// llmRecordsPruneBatch caps one DELETE statement so a large backlog is
// removed in short transactions instead of one long-running one.
const llmRecordsPruneBatch = 5000

// PruneLLMRecordsOlderThan deletes llm_records rows timestamped before
// cutoff, in batches, and returns how many rows were deleted. Deleting
// leaves dead tuples that autovacuum reclaims for reuse; dumps only ever
// contain live rows either way.
func (d *DB) PruneLLMRecordsOlderThan(cutoff time.Time) (int64, error) {
	var total int64
	for {
		res, err := d.Exec(`
DELETE FROM llm_records
WHERE id IN (SELECT id FROM llm_records WHERE ts < $1 ORDER BY id LIMIT $2)`, cutoff, llmRecordsPruneBatch)
		if err != nil {
			return total, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += n
		if n < llmRecordsPruneBatch {
			return total, nil
		}
	}
}

// PruneLLMRecords deletes llm_records rows older than retention.
func (d *DB) PruneLLMRecords(retention time.Duration) (int64, error) {
	return d.PruneLLMRecordsOlderThan(time.Now().Add(-retention))
}
