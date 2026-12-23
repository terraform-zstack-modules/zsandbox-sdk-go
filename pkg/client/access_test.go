package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
)

func TestRegisteredRead(t *testing.T) {
	const id = "01900000-0000-7000-8000-000000000012"
	var calls atomic.Int32
	c := deliveryClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			calls.Add(1)
			if r.Header.Get("Idempotency-Key") == "original" {
				panic(http.ErrAbortHandler)
			}
			http.Error(w, `{"error":"sensitive-marker"}`, 403)
			return
		}
		if r.URL.Path != "/api/v1alpha1/sandboxes/"+id+"/reads/original" {
			t.Error("unexpected status route")
		}
		fmt.Fprintf(w, `{"requestId":%q,"state":"Succeeded","amount":42,"debug":"hidden"}`, id)
	})
	_, err := c.SubmitRead(context.Background(), id, "original", "summary", "2026-01-02")
	var u *ReadUnknown
	if !errors.As(err, &u) || u.RequestKey != "original" {
		t.Fatal(err)
	}
	if r, e := c.ReadStatus(context.Background(), id, u.RequestKey); e != nil || *r.Amount != 42 {
		t.Fatal(e)
	}
	_, err = c.SubmitRead(context.Background(), id, "refused", "summary", "2026-01-02")
	var api *SandboxError
	if !errors.As(err, &api) || api.Code != "ACCESS_DENIED" {
		t.Fatal(err)
	}
	if _, err = c.SubmitRead(context.Background(), id, "bad", "https://example.com", "2026-01-02"); err == nil || calls.Load() != 2 {
		t.Fatal("unexpected upstream request")
	}
}

func TestRegisteredReadRecovery(t *testing.T) {
	const id = "01900000-0000-7000-8000-000000000012"
	var calls atomic.Int32
	c := deliveryClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, `{"error":"UNAVAILABLE"}`, 503)
	})
	_, submit := c.SubmitRead(context.Background(), id, "original", "summary", "2026-01-02")
	_, lookup := c.ReadStatus(context.Background(), id, "original")
	if Recovery(submit, true) != "check_original" || Recovery(lookup, false) != "retry_read" || calls.Load() != 2 {
		t.Fatalf("submit=%s lookup=%s requests=%d", Recovery(submit, true), Recovery(lookup, false), calls.Load())
	}
}
