package server

import (
	"context"
	"log/slog"
	"time"

	"github.com/Autumn-27/artex/db"
)

// llmRecordsPruneInterval is how often the llm_records retention pruner
// sweeps rows older than db.LLMRecordsRetention.
const llmRecordsPruneInterval = 30 * time.Minute

// startLLMRecordsPruner deletes llm_records rows older than the retention
// window (db.LLMRecordsRetention, 24h) once at startup and then on an
// interval until ctx is cancelled. llm_records stores the full request and
// response bodies of every recorded LLM call, so without retention it grows
// without bound (it reached 22GB against ~2GB of all operational tables)
// and inflates every database dump. Nothing operational reads the table
// back — token accounting lives in llm_usage — so pruning only bounds the
// forensic window. The first sweep also clears any backlog restored from a
// snapshot taken before retention existed.
func startLLMRecordsPruner(ctx context.Context, pg *db.DB) {
	if pg == nil {
		return
	}
	go func() {
		prune := func() {
			n, err := pg.PruneLLMRecords(db.LLMRecordsRetention)
			switch {
			case err != nil:
				slog.Warn("[llmrec] retention prune failed", "err", err)
			case n > 0:
				slog.Info("[llmrec] pruned expired records", "deleted", n, "retention", db.LLMRecordsRetention.String())
			}
		}
		prune()
		ticker := time.NewTicker(llmRecordsPruneInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				prune()
			}
		}
	}()
}
