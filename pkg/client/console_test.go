package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestConsoleWire(t *testing.T) {
	const (
		id     = "01900000-0000-7000-8000-000000000001"
		prefix = "/api/v1alpha1"
		at     = "2026-12-19T09:14:15Z"
		cursor = "a+_b-"
		label  = "评审 a + b"
	)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer test" {
			t.Error("missing authorization")
		}
		w.Header().Set("Content-Type", "application/json")
		route := strings.TrimPrefix(r.URL.Path, prefix)
		if route != "/sandboxes/inventory" || r.Method != "POST" {
			if r.Method != "GET" || r.Header.Get("Idempotency-Key") != "" {
				t.Error("unexpected write")
			}
		}
		q := r.URL.Query()
		switch route {
		case "/capabilities":
			fmt.Fprintf(w, `{"revision":"console-v1","serverTime":%q,"features":{"inventory":true}}`, at)
		case "/sandboxes/inventory":
			if r.Method == "POST" {
				var body struct{ Metadata map[string]string }
				if json.NewDecoder(r.Body).Decode(&body) != nil || body.Metadata["team"] != label || r.Header.Get("Idempotency-Key") != "req-1" {
					t.Error("lost intent")
				}
				w.WriteHeader(202)
				fmt.Fprintf(w, `{"sandboxId":%q,"operationId":"one"}`, id)
				return
			}
			if q.Get("createdFrom") != at || q.Get("labelValue") != label || q.Get("cursor") != cursor {
				t.Errorf("bad query %v", q)
			}
			fmt.Fprintf(w, `{"asOf":%q,"items":[{"sandboxId":%q,"state":"FutureState","metadata":{"team":%q},"memoryMiB":128}],"hasMore":true,"nextCursor":"next"}`, at, id, label)
		case "/sandboxes/" + id + "/executions":
			if q.Get("kind") != "command" {
				t.Error("missing execution filter")
			}
			fmt.Fprintf(w, `{"asOf":%q,"items":[{"executionId":"exe","state":"Exited","exitCode":0,"kind":"command","at":%q}]}`, at, at)
		case "/sandboxes/" + id + "/logs":
			if q.Get("q") != "FAILED" {
				t.Error("missing log filter")
			}
			fmt.Fprintf(w, `{"asOf":%q,"items":[],"partial":true}`, at)
		case "/sandboxes/" + id + "/lifecycle":
			fmt.Fprintf(w, `{"asOf":%q,"items":[]}`, at)
		case "/sandboxes/" + id + "/network":
			fmt.Fprintf(w, `{"asOf":%q,"controlledRead":"disabled","preview":"denied"}`, at)
		case "/sandboxes/" + id + "/metrics":
			if q.Get("step") != "60" {
				t.Error("missing step")
			}
			fmt.Fprintf(w, `{"asOf":%q,"step":60,"items":[{"sandboxId":%q,"quality":"partial","cpuPercent":null,"diskBytes":0}]}`, at, id)
		case "/sandboxes/metrics/latest":
			if q.Get("ids") != id {
				t.Error("missing ids")
			}
			fmt.Fprintf(w, `{"asOf":%q,"items":[{"sandboxId":%q,"quality":"missing"}]}`, at, id)
		case "/governance/concurrency":
			fmt.Fprintf(w, `{"asOf":%q,"project":"demo","running":0,"peak":null,"limits":[],"items":[]}`, at)
		default:
			t.Error("unexpected path", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	c, err := NewSandboxClient(server.URL, func(context.Context) (string, error) { return "test", nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if cap, e := c.Capabilities(ctx); e != nil || !cap.Features["inventory"] {
		t.Fatal(cap, e)
	}
	if receipt, e := c.CreateLabeled(ctx, SandboxCreateOptions{TemplateVersion: "test"}, map[string]string{"team": label}, "req-1"); e != nil || receipt.SandboxID != id {
		t.Fatal(receipt, e)
	}
	c = c.ReadOnly()
	start, _ := time.Parse(time.RFC3339, at)
	k, v, cur := "team", label, cursor
	if page, e := c.Inventory(ctx, InventoryQuery{CreatedFrom: &start, LabelKey: &k, LabelValue: &v, Cursor: &cur}); e != nil || page.NextCursor != "next" || len(page.Items) != 1 || page.Items[0].Metadata[k] != label || page.Items[0].State != "FutureState" || value(page.Items[0].MemoryMiB) != 128 {
		t.Fatal(page, e)
	}
	kind, needle := "command", "FAILED"
	if exec, e := c.Executions(ctx, id, ExecutionQuery{Kind: &kind}); e != nil || len(exec.Items) != 1 || exec.Items[0].ExitCode == nil || *exec.Items[0].ExitCode != 0 {
		t.Fatal(exec, e)
	}
	if logs, e := c.Logs(ctx, id, LogQuery{Q: &needle}); e != nil || !logs.Partial {
		t.Fatal(logs, e)
	}
	if _, e := c.Lifecycle(ctx, id, LifecycleQuery{}); e != nil {
		t.Fatal(e)
	}
	if _, e := c.Network(ctx, id); e != nil {
		t.Fatal(e)
	}
	step := MetricStep(60)
	if p, e := c.Metrics(ctx, id, MetricsQuery{Step: &step}); e != nil || len(p.Items) != 1 || p.Items[0].CPUPercent != nil || p.Items[0].DiskBytes == nil || *p.Items[0].DiskBytes != 0 {
		t.Fatal(p, e)
	}
	if _, e := c.LatestMetrics(ctx, []string{id}); e != nil {
		t.Fatal(e)
	}
	if v, e := c.Concurrency(ctx); e != nil || v.Running == nil || v.Peak != nil {
		t.Fatal(v, e)
	}
	if _, e := c.LatestMetrics(ctx, []string{id, id}); !errors.Is(e, ErrConsoleQuery) {
		t.Fatal(e)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, e := c.Metrics(cancelled, id, MetricsQuery{}); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	if calls.Load() != 10 {
		t.Fatal("extra calls", calls.Load())
	}
}

func TestInventoryOrderAndActionDecisions(t *testing.T) {
	id := "01900000-0000-7000-8000-000000000001"
	order, key := InventoryOrder("asc"), InventorySort("expiresAt")
	var calls atomic.Int32
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		q := r.URL.Query()
		if q.Get("sandboxId") != id || q.Get("sort") != "expiresAt" || q.Get("order") != "asc" {
			t.Errorf("ordering lost: %v", q)
		}
		fmt.Fprintf(w, `{"asOf":"2026-12-19T01:02:03Z","items":[{"sandboxId":%q,"connectAction":{"state":"unknown","reason":"STALE"}}],"createAction":{"state":"denied","reason":"LIMIT","resource":"vcpus"}}`, id)
	}))
	defer h.Close()
	c, _ := NewSandboxClient(h.URL, func(context.Context) (string, error) { return "test", nil }, nil)
	q := InventoryQuery{SandboxID: &id, Sort: &key, Order: &order}
	p, err := c.Inventory(context.Background(), q)
	if err != nil || len(p.Items) != 1 || p.CreateAction == nil || p.CreateAction.Resource == nil || *p.CreateAction.Resource != "vcpus" ||
		p.Items[0].ConnectAction == nil || p.Items[0].ConnectAction.State != "unknown" {
		t.Fatal(p, err)
	}
	bad, badOrder, badSort := "bad", InventoryOrder("up"), InventorySort("q")
	for _, invalid := range []InventoryQuery{{SandboxID: &bad}, {Order: &badOrder}, {Sort: &badSort}} {
		if _, err := c.Inventory(context.Background(), invalid); !errors.Is(err, ErrConsoleQuery) {
			t.Errorf("invalid query accepted: %v", err)
		}
	}
	if calls.Load() != 1 {
		t.Error("invalid query reached service")
	}
}

func TestDiagnosticContinuation(t *testing.T) {
	id, gen, mark := "01900000-0000-7000-8000-000000000001", int64(0), "n+/="
	var calls atomic.Int32
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		q := r.URL.Query()
		if q.Get("after") != mark || q.Get("generation") != "0" || q.Get("executionId") != id || q.Has("cursor") {
			t.Errorf("lost diagnostic filters: %v", q)
		}
		if n == 4 {
			io.WriteString(w, `{"asOf":"2026-12-19T01:02:03Z","items":[],"hasMore":false}`)
			return
		}
		io.WriteString(w, `{"asOf":"2026-12-19T01:02:03Z","items":[{"sequence":"9007199254740993","exitCode":7}],"watermark":"next","hasMore":true,"truncated":true,"expired":false}`)
	}))
	defer h.Close()
	c, _ := NewSandboxClient(h.URL, func(context.Context) (string, error) { return "test", nil }, nil)
	ctx := context.Background()
	check := func(page ConsolePage[DiagnosticEvent], err error) {
		t.Helper()
		if err != nil || page.Watermark != "next" || page.NextCursor != "" || !page.HasMore ||
			page.Expired == nil || *page.Expired || page.Truncated == nil || !*page.Truncated ||
			len(page.Items) != 1 || page.Items[0].Sequence != "9007199254740993" {
			t.Fatal(page, err)
		}
	}
	q := LogQuery{After: &mark, ExecutionID: &id, Generation: &gen}
	check(c.Logs(ctx, id, q))
	check(c.Executions(ctx, id, ExecutionQuery{After: &mark, ExecutionID: &id, Generation: &gen}))
	check(c.Lifecycle(ctx, id, LifecycleQuery{After: &mark, ExecutionID: &id, Generation: &gen}))
	if _, err := c.Logs(ctx, id, q); !errors.Is(err, ErrIntegrity) {
		t.Fatal("accepted missing watermark")
	}
	q.Cursor = &mark
	if _, err := c.Logs(ctx, id, q); !errors.Is(err, ErrConsoleQuery) || calls.Load() != 4 {
		t.Fatal("ambiguous paging sent")
	}
}

func TestConsoleFailClosed(t *testing.T) {
	for _, code := range []int{200, 403, 404, 503} {
		var calls atomic.Int32
		h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.WriteHeader(code)
			io.WriteString(w, `{}`)
		}))
		c, _ := NewSandboxClient(h.URL, func(context.Context) (string, error) { return "test", nil }, nil)
		if _, err := c.Capabilities(context.Background()); err == nil {
			t.Error("invalid discovery accepted", code)
		}
		if _, err := c.CreateLabeled(context.Background(), SandboxCreateOptions{TemplateVersion: "agent-linux-v3"}, map[string]string{"a": "b"}, "same"); err == nil || calls.Load() != 2 {
			t.Error("invalid write receipt or replay", code)
		}
		h.Close()
	}
}

func TestNetworkEvidence(t *testing.T) {
	for _, direction := range []string{"outbound", "inbound"} {
		h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"asOf":"2026-12-19T09:14:15Z","controlledRead":"denied","preview":"disabled","facts":{"inbound":{"direction":"inbound"},"outbound":{"direction":%q},"operations":[{"operation":"fetch","target":"docs","source":"application-grant","status":"Succeeded","version":1,"expiresAt":"2026-12-20T00:00:00Z","reason":"UNRESOLVED","unresolved":true}],"unavailable":["dns"],"lastDenial":{"reason":"READ_DENIED","generation":1}}}`, direction)
		}))
		c, _ := NewSandboxClient(h.URL, func(context.Context) (string, error) { return "test", nil }, nil)
		got, err := c.Network(context.Background(), "01900000-0000-7000-8000-000000000001")
		h.Close()
		if direction == "outbound" {
			if err != nil || got.Facts == nil || len(got.Facts.Operations) != 1 || got.Facts.Operations[0].Reason != "UNRESOLVED" || got.Facts.LastDenial == nil || got.Facts.LastDenial.Reason != "READ_DENIED" || got.Facts.Inbound.ObservedAt != nil {
				t.Fatal(got, err)
			}
		} else if !errors.Is(err, ErrIntegrity) {
			t.Fatal(err)
		}
	}
}

func TestInventoryAssist(t *testing.T) {
	var calls atomic.Int32
	c := deliveryClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		q := r.URL.Query()
		if q.Get("suggest") == "team=" {
			fmt.Fprint(w, `{"asOf":"2026-12-19T00:00:00Z","items":[],"hasMore":false,"suggestions":["team=评审+b"]}`)
			return
		}
		if q.Get("labels") != `[["team","评审+b"],["stage","x=y"]]` {
			t.Error(q)
		}
		fmt.Fprint(w, `{"asOf":"2026-12-19T00:00:00Z","items":[],"hasMore":false}`)
	})
	prefix := "team="
	labels, e := InventoryLabels([][2]string{{"team", "评审+b"}, {"stage", "x=y"}})
	if e != nil {
		t.Fatal(e)
	}
	page, e := c.Inventory(context.Background(), InventoryQuery{Suggest: &prefix})
	if e != nil || page.Suggestions == nil || (*page.Suggestions)[0] != "team=评审+b" {
		t.Fatal(e)
	}
	if _, e = c.Inventory(context.Background(), InventoryQuery{Labels: labels}); e != nil {
		t.Fatal(e)
	}
	key := "team"
	for _, q := range []InventoryQuery{{Labels: labels, LabelKey: &key, LabelValue: &key}, {Labels: labels, Suggest: &prefix}} {
		if _, e = c.Inventory(context.Background(), q); !errors.Is(e, ErrConsoleQuery) {
			t.Fatal(e)
		}
	}
	if calls.Load() != 2 {
		t.Fatal(calls.Load())
	}
}

func TestDiagnosticAnchor(t *testing.T) {
	const id = "01900000-0000-7000-8000-000000000001"
	const stamp = "2026-12-19T00:00:00.123456Z"
	at, _ := time.Parse(time.RFC3339Nano, stamp)
	anchor, direction := "9007199254740993", LogDirection("newer")
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("asOf") != stamp || q.Get("direction") != "newer" || q.Get("anchor") != "9007199254740993" {
			t.Error(q)
		}
		items := `[{"sequence":"9007199254740993","level":"info"}]`
		if q.Has("level") {
			items = "[]"
		}
		fmt.Fprintf(w, `{"asOf":%q,"hasMore":false,"items":%s}`, stamp, items)
	}))
	defer s.Close()
	c, _ := NewSandboxClient(s.URL, func(context.Context) (string, error) { return "test", nil }, nil)
	q := LogQuery{AsOf: &at, Anchor: &anchor, Direction: &direction}
	if _, e := c.Logs(context.Background(), id, q); e != nil {
		t.Fatal(e)
	}
	level := "warn"
	q.Level = &level
	if _, e := c.Logs(context.Background(), id, q); e != ErrIntegrity {
		t.Fatal(e)
	}
	q.After = &anchor
	if _, e := c.Logs(context.Background(), id, q); e != ErrConsoleQuery {
		t.Fatal(e)
	}
}
