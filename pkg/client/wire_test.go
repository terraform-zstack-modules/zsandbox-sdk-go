package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

func TestGeneratedSandboxWire(t *testing.T) {
	const base = "/api/v1alpha1/sandboxes"
	const closedAt = "2026-01-01T00:00:00Z"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte("hello")))
	var calls atomic.Int32
	type expected struct {
		method, path, accept, key, media string
		body                             string
		status                           int
		response                         string
	}
	sequence := []expected{
		{"POST", base, "application/json", "create", "application/json", `{"templateVersion":"approved","ttlSeconds":0}`, 202, `{"sandboxId":"box","operationId":"op"}`},
		{"GET", base + "?limit=50&offset=0&reference=a%2Bb", "application/json", "", "", "", 200, `{"items":[{"sandboxId":"box","state":"Accepted"},{"sandboxId":"closed","state":"Expired","admissionClosedAt":"` + closedAt + `","reclaimedAt":null}],"hasMore":true}`},
		{"GET", base + "/box", "application/json", "", "", "", 200, `{"sandboxId":"box","state":"Ready","reclaimedAt":null}`},
		{"GET", base + "/closed", "application/json", "", "", "", 200, `{"sandboxId":"closed","state":"Expired","admissionClosedAt":"` + closedAt + `","reclaimedAt":null}`},
		{"GET", base + "/box/connect", "application/json", "", "", "", 200, `{"ready":true,"protocolVersion":2}`},
		{"PUT", base + "/box/files/work/a%20b", "application/json", "file", "application/octet-stream", "hello", 200, `{"sha256":"` + digest + `"}`},
		{"GET", base + "/box/files/work/a%20b", "application/octet-stream", "", "", "", 200, "hello"},
		{"POST", base + "/box/executions", "application/json", "exec", "application/json", `{"argv":["false","a b"]}`, 202, `{"executionId":"run","state":"Running","exitCode":null}`},
		{"GET", base + "/box/executions/run", "application/json", "", "", "", 200, `{"executionId":"run","state":"Exited","exitCode":3}`},
		{"GET", base + "/box/executions/run/events", "text/event-stream", "", "", "", 200, "id: 8\nevent: exit\ndata: {\"cursor\":8,\"type\":\"exit\",\"exitCode\":3}\n\nevent: end\ndata: {}\n\n"},
		{"POST", base + "/box/executions/run/cancel", "application/json", "cancel", "", "", 200, `{"executionId":"run","state":"Exited","exitCode":3}`},
		{"DELETE", base + "/box", "application/json", "destroy", "", "", 202, `{"sandboxId":"box","operationId":"remove"}`},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(calls.Add(1)) - 1
		if n >= len(sequence) {
			t.Error("unexpected call")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		want := sequence[n]
		wantURL, _ := url.Parse(want.path)
		if r.Method != want.method || r.URL.EscapedPath() != wantURL.EscapedPath() || r.URL.Query().Encode() != wantURL.Query().Encode() ||
			r.Header.Get("Accept") != want.accept || r.Header.Get("Idempotency-Key") != want.key ||
			r.Header.Get("Content-Type") != want.media || r.Header.Get("Authorization") != "Bearer wire-test" {
			t.Errorf("request %d differs from its contract: %s %s", n, r.Method, r.URL.RequestURI())
		}
		body, _ := io.ReadAll(r.Body)
		bodyMatches := string(body) == want.body
		if want.media == "application/json" && json.Valid(body) {
			var got, expected map[string]any
			_ = json.Unmarshal(body, &got)
			_ = json.Unmarshal([]byte(want.body), &expected)
			g, _ := json.Marshal(got)
			e, _ := json.Marshal(expected)
			bodyMatches = bytes.Equal(g, e)
		}
		if !bodyMatches {
			t.Errorf("unexpected body in request %d: %s", n, body)
		}
		if want.media == "application/octet-stream" && r.Header.Get("X-Content-SHA256") != digest {
			t.Error("missing upload checksum")
		}
		if want.accept == "application/octet-stream" {
			w.Header().Set("X-Content-SHA256", digest)
		}
		if want.accept == "text/event-stream" && r.Header.Get("Last-Event-ID") != "7" {
			t.Error("missing resume cursor")
		}
		w.Header().Set("Content-Type", want.accept)
		w.WriteHeader(want.status)
		_, _ = io.WriteString(w, want.response)
	}))
	defer server.Close()
	c, err := NewSandboxClient(server.URL, func(context.Context) (string, error) { return "wire-test", nil }, server.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	zero := 0
	receipt, err := c.CreateWithOptions(ctx, SandboxCreateOptions{TemplateVersion: "approved", TTLSeconds: &zero}, "create")
	check(err)
	if receipt.OperationID != "op" {
		t.Fatal(receipt)
	}
	list, err := c.List(ctx, "a+b", 50, 0)
	check(err)
	if len(list) != 2 || list[0].State != "Accepted" || list[0].AdmissionClosedAt != nil ||
		!list[1].DestroyConfirmed() || list[1].ReclaimedAt != nil ||
		list[1].AdmissionClosedAt == nil || list[1].AdmissionClosedAt.Format(time.RFC3339) != closedAt {
		t.Fatal(list)
	}
	desc, err := c.Get(ctx, "box")
	check(err)
	if desc.State != "Ready" || desc.ReclaimedAt != nil {
		t.Fatal(desc)
	}
	closed, err := c.Get(ctx, "closed")
	check(err)
	if !closed.DestroyConfirmed() || closed.ReclaimedAt != nil ||
		closed.AdmissionClosedAt == nil || closed.AdmissionClosedAt.Format(time.RFC3339) != closedAt {
		t.Fatal(closed)
	}
	check(c.WaitReady(ctx, "box"))
	checksum, err := c.WriteFile(ctx, "box", "work/a b", "file", []byte("hello"))
	check(err)
	if checksum != digest {
		t.Fatal(checksum)
	}
	out, err := c.ReadFile(ctx, "box", "work/a b")
	check(err)
	if string(out) != "hello" {
		t.Fatal(out)
	}
	run, err := c.StartExecution(ctx, "box", "exec", []string{"false", "a b"})
	check(err)
	if run.State != "Running" || run.ExecutionID != "run" {
		t.Fatal(run)
	}
	finished, err := c.Execution(ctx, "box", "run")
	check(err)
	if finished.State != "Exited" || finished.ExitCode != 3 {
		t.Fatal(finished)
	}
	cursor, err := c.Subscribe(ctx, "box", "run", 7, func(event SandboxEvent) error {
		if event.ExitCode == nil || *event.ExitCode != 3 {
			t.Fatal(event)
		}
		return nil
	})
	check(err)
	if cursor != 8 {
		t.Fatal(cursor)
	}
	_, err = c.CancelExecution(ctx, "box", "run", "cancel")
	check(err)
	check(c.Destroy(ctx, "box", "destroy"))
	if calls.Load() != int32(len(sequence)) {
		t.Fatal(calls.Load())
	}
}

func TestWaitingUsesCallerDeadlineAndUnknownExecutionDoesNotReplay(t *testing.T) {
	var writes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			<-r.Context().Done()
			return
		}
		writes.Add(1)
		w.Header().Set("X-Execution-ID", "known")
		w.WriteHeader(202)
		_, _ = io.WriteString(w, "{")
	}))
	defer server.Close()
	c, _ := NewSandboxClient(server.URL, func(context.Context) (string, error) { return "test", nil }, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := c.WaitReady(ctx, "box"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("wait error: %v", err)
	}
	var detail *SandboxError
	_, err := c.Exec(context.Background(), "box", "original", []string{"true"})
	if !errors.As(err, &detail) || detail.ExecutionID != "known" || detail.Code != "OUTCOME_UNKNOWN" || writes.Load() != 1 {
		t.Fatalf("expected recovery identity and exactly one write, got %v", err)
	}
}

func TestStreamCallbackAndDownloadBoundaries(t *testing.T) {
	stop := errors.New("consumer stopped")
	var calls atomic.Int32
	data := make([]byte, SandboxFileLimit)
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodGet {
			t.Error("closing subscription or validating a file must not trigger a write")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/api/v1alpha1/sandboxes/box/executions/run/events":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "id: 1\nevent: stdout\ndata: {\"cursor\":1,\"type\":\"stdout\"}\n\n")
		default:
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("X-Content-SHA256", digest)
			if r.URL.Path == "/api/v1alpha1/sandboxes/box/files/mismatch" {
				_, _ = w.Write([]byte("wrong"))
				return
			}
			_, _ = w.Write(data)
			if r.URL.Path == "/api/v1alpha1/sandboxes/box/files/overflow" {
				_, _ = w.Write([]byte{1})
			}
		}
	}))
	defer server.Close()
	c, _ := NewSandboxClient(server.URL, func(context.Context) (string, error) { return "test", nil }, nil)
	ctx := context.Background()
	if n, err := c.Subscribe(ctx, "box", "run", 0, func(SandboxEvent) error { return stop }); n != 0 || !errors.Is(err, stop) {
		t.Fatalf("callback failure consumed the event: %d, %v", n, err)
	}
	if err := c.DownloadFile(ctx, "box", "exact", io.Discard); err != nil {
		t.Fatalf("8 MiB download rejected: %v", err)
	}
	for _, name := range []string{"overflow", "mismatch", "../invalid"} {
		if err := c.DownloadFile(ctx, "box", name, io.Discard); err == nil {
			t.Fatalf("invalid file %s accepted", name)
		}
	}
	if calls.Load() != 4 {
		t.Fatalf("expected four reads and no writes, got %d requests", calls.Load())
	}
}
