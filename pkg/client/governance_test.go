package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestGovernanceExportAtomic(t *testing.T) {
	for _, mode := range []string{"interrupt", "revoked", "old", "mismatch"} {
		t.Run(mode, func(t *testing.T) {
			const snapshot = "01900000-0000-7000-8000-000000000001"
			c := deliveryClient(t, func(w http.ResponseWriter, r *http.Request) {
				var q GovernanceQuery
				if json.NewDecoder(r.Body).Decode(&q) != nil || q.Start != 1 || q.End != 9 || q.Project != "a" || q.Limit != 1 || r.Header.Get("Idempotency-Key") != "export" {
					t.Error("changed filter")
				}
				if mode == "old" {
					http.NotFound(w, r)
					return
				}
				id := snapshot
				if q.Offset > 0 {
					if q.Snapshot == nil || *q.Snapshot != snapshot {
						t.Error("snapshot lost")
					}
					switch mode {
					case "interrupt":
						panic(http.ErrAbortHandler)
					case "revoked":
						w.WriteHeader(403)
						return
					case "mismatch":
						id = "01900000-0000-7000-8000-000000000002"
					}
				}
				json.NewEncoder(w).Encode(GovernancePage{Rows: []string{"[]"}, Snapshot: id, Count: 2, Precision: 6, Rounding: "half-away-from-zero", Totals: map[string]string{}})
			})
			dir := t.TempDir()
			_, e := c.ExportGovernance(context.Background(), "export", GovernanceQuery{Project: "a", Layer: "inner", Start: 1, End: 9, Limit: 1}, filepath.Join(dir, "report.json"))
			if e == nil || mode == "old" && !errors.Is(e, ErrGovernanceUnsupported) {
				t.Fatal(e)
			}
			if files, e := os.ReadDir(dir); e != nil || len(files) != 0 {
				t.Fatal(files, e)
			}
		})
	}
}
