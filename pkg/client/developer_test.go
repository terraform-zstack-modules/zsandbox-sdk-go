package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
)

func TestPreviewNotCreated(t *testing.T) {
	const box = "01900000-0000-7000-8000-000000000012"
	const eid = "01900000-0000-7000-8000-000000000013"
	for _, tc := range []struct {
		status     int
		code, want string
	}{
		{404, "PREVIEW_NOT_CREATED", "PREVIEW_NOT_CREATED"},
		{404, "NOT_FOUND", "DEVELOPMENT_UNSUPPORTED"},
		{403, "PREVIEW_NOT_CREATED", "FORBIDDEN"},
		{501, "PREVIEW_UNSUPPORTED", "DEVELOPMENT_UNSUPPORTED"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			var calls atomic.Int32
			c := deliveryClient(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Header.Get("Idempotency-Key") != "original" {
					t.Error("unexpected key")
				}
				w.WriteHeader(tc.status)
				fmt.Fprintf(w, `{"error":%q}`, tc.code)
			})
			port, seconds := int64(8080), int64(120)
			_, err := c.Preview(context.Background(), box, "original", PreviewCommand{Action: "open", ExecutionID: eid, Port: &port, Seconds: &seconds})
			var problem *SandboxError
			if !errors.As(err, &problem) || problem.Status != tc.status || problem.Code != tc.want || calls.Load() != 1 {
				t.Fatalf("calls=%d err=%v", calls.Load(), err)
			}
		})
	}
}

func TestInputNotReplayed(t *testing.T) {
	var calls atomic.Int32
	c := deliveryClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		panic(http.ErrAbortHandler)
	})
	const box = "01900000-0000-7000-8000-000000000012"
	id := "01900000-0000-7000-8000-000000000013"
	data := []byte("unconfirmed")
	seq := int64(1)
	_, err := c.Developer(context.Background(), box, "key", DeveloperCommand{Action: "input", Input: &data, Sequence: &seq, ExecutionID: &id})
	if err == nil || calls.Load() != 1 {
		t.Fatal("lost input was acknowledged or replayed")
	}
}

func TestLookupPreview(t *testing.T) {
	const box = "01900000-0000-7000-8000-000000000012"
	const eid = "01900000-0000-7000-8000-000000000013"
	var calls atomic.Int32
	c := deliveryClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Idempotency-Key") != "original" {
			t.Error("unexpected key")
		}
		w.WriteHeader(409)
		fmt.Fprint(w, `{"error":"PREVIEW_UNCONFIRMED"}`)
	}).ReadOnly()
	_, err := c.LookupPreview(context.Background(), box, "original", eid, 120)
	var problem *SandboxError
	if !errors.As(err, &problem) || problem.Code != "PREVIEW_UNCONFIRMED" || calls.Load() != 1 {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = c.LookupPreview(ctx, box, "original", eid, 120)
	if !errors.Is(err, context.Canceled) || calls.Load() != 1 {
		t.Fatal(err)
	}
}
