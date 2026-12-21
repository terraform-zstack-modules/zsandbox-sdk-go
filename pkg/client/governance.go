package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	wire "github.com/terraform-zstack-modules/zsandbox-sdk-go/internal/generated"
	"maps"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
)

type GovernanceQuery = wire.GovernanceQuery
type GovernancePage = wire.GovernancePage

var ErrGovernanceUnsupported = errors.New("governance unavailable on this server")

func (c *SandboxClient) GovernancePage(ctx context.Context, key string, q GovernanceQuery) (GovernancePage, error) {
	var page GovernancePage
	if !readKey.MatchString(key) || q.Offset < 0 || q.Limit < 1 || q.Limit > 100 || q.Csv != nil && *q.Csv {
		return page, errors.New("invalid governance query")
	}
	err := c.request(ctx, func(ctx context.Context, e ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.QueryGovernance(ctx, &wire.QueryGovernanceParams{IdempotencyKey: key}, q, e...)
	}, &page)
	var api *SandboxError
	if errors.As(err, &api) && (api.Status == 404 || api.Status == 405) {
		return page, ErrGovernanceUnsupported
	}
	if err == nil && (!readUUID.MatchString(page.Snapshot) || q.Snapshot != nil && *q.Snapshot != page.Snapshot || page.Count < 0 || page.Precision != 6 || page.Rounding != "half-away-from-zero" || page.Rows == nil || page.Totals == nil || int64(len(page.Rows)) != min(q.Limit, max(0, page.Count-q.Offset))) {
		return page, ErrIntegrity
	}
	return page, err
}

// Governance retrieves every authorized page before publishing a snapshot.
func (c *SandboxClient) Governance(ctx context.Context, key string, q GovernanceQuery) (GovernancePage, error) {
	q.Offset = 0
	first, err := c.GovernancePage(ctx, key, q)
	if err != nil {
		return GovernancePage{}, err
	}
	q.Snapshot = &first.Snapshot
	for int64(len(first.Rows)) < first.Count {
		q.Offset = int64(len(first.Rows))
		next, err := c.GovernancePage(ctx, key, q)
		if err != nil {
			return GovernancePage{}, err
		}
		if next.Hash != first.Hash || next.Count != first.Count || !maps.Equal(next.Totals, first.Totals) || !slices.Equal(next.Columns, first.Columns) || next.Quota != first.Quota {
			return GovernancePage{}, ErrIntegrity
		}
		first.Rows = append(first.Rows, next.Rows...)
	}
	sort.Strings(first.Rows)
	h := sha256.New()
	sums := map[string]*big.Rat{}
	for _, s := range first.Rows {
		fmt.Fprintln(h, s)
		var f []string
		if json.Unmarshal([]byte(s), &f) != nil || len(f) != 22 {
			return GovernancePage{}, ErrIntegrity
		}
		if f[19] != "" {
			n, ok := new(big.Rat).SetString(f[19])
			if !ok {
				return GovernancePage{}, ErrIntegrity
			}
			if sums[f[17]] == nil {
				sums[f[17]] = new(big.Rat)
			}
			sums[f[17]].Add(sums[f[17]], n)
		}
	}
	if hex.EncodeToString(h.Sum(nil)) != first.Hash || len(sums) != len(first.Totals) {
		return GovernancePage{}, ErrIntegrity
	}
	for c, n := range sums {
		if n.FloatString(6) != first.Totals[c] {
			return GovernancePage{}, ErrIntegrity
		}
	}
	return first, ctx.Err()
}

func (c *SandboxClient) ExportGovernance(ctx context.Context, key string, q GovernanceQuery, path string) (GovernancePage, error) {
	report, err := c.Governance(ctx, key, q)
	if err != nil {
		return GovernancePage{}, err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".governance-*")
	if err != nil {
		return GovernancePage{}, err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(report)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = os.Link(f.Name(), path)
	}
	if err != nil {
		return GovernancePage{}, err
	}
	return report, nil
}
