package client

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
)

func TestWorkspaceRecoverByKey(t *testing.T) {
	var writes atomic.Int32
	c := deliveryClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			if r.Header.Get("Idempotency-Key") != "restore-key" {
				t.Error("wrong original key")
			}
			writes.Add(1)
			panic(http.ErrAbortHandler)
		}
		if r.URL.Path != "/api/v1alpha1/workspace-operations/restore-key" {
			t.Error("wrong operation path")
		}
		io.WriteString(w, `{"key":"restore-key","intent":{"action":"restore"},"state":"Pending","workspaceId":"01900000-0000-7000-8000-000000000012"}`)
	})
	ctx := context.Background()
	_, e := c.SubmitWorkspace(ctx, "restore-key", WorkspaceIntent{Action: "restore"})
	var unknown *WorkspaceUnknown
	if !errors.As(e, &unknown) || unknown.Key != "restore-key" {
		t.Fatal(e)
	}
	r, e := c.WorkspaceOperation(ctx, unknown.Key)
	if e != nil || r.State != "Pending" || writes.Load() != 1 {
		t.Fatal("lost intent or replayed write", e)
	}
}

func TestWakeRefusalDoesNotTriggerDiskReplay(t *testing.T) {
	for _, state := range []string{"NoCapacity", "DiskRequired"} {
		var writes atomic.Int32
		c := deliveryClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "POST" {
				writes.Add(1)
			}
			io.WriteString(w, `{"key":"wake-key","intent":{"action":"wake","mode":"memory"},"mode":"memory","state":"`+state+`","workspaceId":"01900000-0000-7000-8000-000000000012","versionId":"01900000-0000-7000-8000-000000000013"}`)
		})
		mode := WorkspaceMemory
		intent := WorkspaceIntent{Action: "wake", Mode: &mode}
		r, e := c.SubmitWorkspace(context.Background(), "wake-key", intent)
		if e != nil || string(r.State) != state || r.VersionID == nil || writes.Load() != 1 {
			t.Fatal(state, e)
		}
	}
}

func TestDiscoveryErrorCodes(t *testing.T) {
	var requests atomic.Int32
	c := deliveryClient(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/api/v1alpha1/workspaces":
			if r.Header.Get("Idempotency-Key") != "wake-1" {
				t.Error("wake key changed")
			}
			w.WriteHeader(409)
			io.WriteString(w, `{"error":"DISK_REQUIRED"}`)
		case "/api/v1alpha1/sandboxes":
			w.WriteHeader(409)
			io.WriteString(w, `{"error":"TEMPLATE_UNAVAILABLE"}`)
		case "/api/v1alpha1/sandboxes/box/directory":
			w.WriteHeader(501)
			io.WriteString(w, `{"error":"DIRECTORY_UNSUPPORTED"}`)
		default:
			t.Error("unexpected request", r.URL.Path)
		}
	})
	check := func(err error, status int, reason string) {
		t.Helper()
		var problem *SandboxError
		if !errors.As(err, &problem) || problem.Status != status || problem.Code != reason {
			t.Fatalf("%s: %v", reason, err)
		}
	}
	ctx := context.Background()
	mode := WorkspaceMemory
	_, err := c.SubmitWorkspace(ctx, "wake-1", WorkspaceIntent{Action: "wake", Mode: &mode})
	check(err, 409, CodeDiskRequired)
	_, err = c.Create(ctx, "agent-linux-v3", "create-1")
	check(err, 409, CodeTemplateUnavailable)
	_, err = c.Directory(ctx, "box", DirectoryQuery{})
	check(err, 501, CodeDirectoryUnsupported)
	if requests.Load() != 3 {
		t.Fatalf("unexpected retry count: %d", requests.Load())
	}
}
