package sqlite

import "context"

var migrationFindingReachability = migration{
	version: 35,
	postMigrate: func(ctx context.Context, tx sqlTxConn) error {
		return ensureColumnsTx(ctx, tx, "findings", []columnDDL{
			{"reachability_json", `ALTER TABLE findings ADD COLUMN reachability_json TEXT NOT NULL DEFAULT ''`},
		})
	},
}
