package sqlite

import "context"

var migrationHAFencing = migration{
	version: 32,
	statements: []string{
		`CREATE TABLE IF NOT EXISTS governance_prune_leases (
			workspace_id TEXT NOT NULL,
			prune_token TEXT NOT NULL,
			started_at_ms INTEGER NOT NULL,
			PRIMARY KEY (workspace_id, prune_token)
		) STRICT, WITHOUT ROWID`,
		`CREATE INDEX IF NOT EXISTS idx_governance_prune_leases_started ON governance_prune_leases(started_at_ms)`,
	},
	postMigrate: func(ctx context.Context, tx sqlTxConn) error {
		if err := ensureColumnsTx(ctx, tx, "analysis_jobs", []columnDDL{
			{"lease_token", `ALTER TABLE analysis_jobs ADD COLUMN lease_token TEXT NOT NULL DEFAULT ''`},
		}); err != nil {
			return err
		}
		if err := ensureColumnsTx(ctx, tx, "governance_chain_meta", []columnDDL{
			{"prune_token", `ALTER TABLE governance_chain_meta ADD COLUMN prune_token TEXT NOT NULL DEFAULT ''`},
		}); err != nil {
			return err
		}
		// Moving a host can requeue a running job outside the lease methods.
		_, err := tx.ExecContext(ctx, `CREATE TRIGGER IF NOT EXISTS trg_analysis_jobs_clear_lease_token
			AFTER UPDATE OF status ON analysis_jobs WHEN NEW.status <> 'running' AND NEW.lease_token <> ''
			BEGIN UPDATE analysis_jobs SET lease_token = '' WHERE id = NEW.id; END`)
		return err
	},
}
