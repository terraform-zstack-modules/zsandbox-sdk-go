package client

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestTenantClientIsolation(t *testing.T) {
	var credentials, requests atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("unexpected redirected request")
	}))
	defer target.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := requests.Add(1)
		if r.Header.Get("Authorization") != fmt.Sprintf("Bearer synthetic-%d", n) {
			t.Error("expected a fresh tenant credential")
		}
		switch n {
		case 1:
			if r.Method != http.MethodGet {
				t.Error("expected read")
			}
			fmt.Fprint(w, `{"sandboxId":"box"}`)
		case 2:
			if r.Method != http.MethodPost || r.Header.Get("Idempotency-Key") != "create-key" {
				t.Error("incorrect create request")
			}
			fmt.Fprint(w, `{"sandboxId":"box","operationId":"op"}`)
		default:
			http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
		}
	}))
	defer origin.Close()
	c, err := NewSandboxClient(origin.URL, func(context.Context) (string, error) {
		return fmt.Sprintf("synthetic-%d", credentials.Add(1)), nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	ro := c.ReadOnly()
	if err := ro.Destroy(ctx, "box", "remove-key"); err == nil || credentials.Load() != 0 || requests.Load() != 0 {
		t.Fatal("write must fail locally")
	}
	if d, err := ro.Get(ctx, "box"); err != nil || d.SandboxID != "box" {
		t.Fatalf("read failed: %v", err)
	}
	if v, err := c.Create(ctx, "template", "create-key"); err != nil || v.OperationID != "op" {
		t.Fatalf("create failed: %v", err)
	}
	if _, err := c.Get(ctx, "box"); err == nil || requests.Load() != 3 || credentials.Load() != 3 {
		t.Fatal("redirect must fail")
	}
}
