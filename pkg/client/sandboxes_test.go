package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSandboxClientExecutionReceipt(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1alpha1/sandboxes/box/executions" || r.Header.Get("Idempotency-Key") != "same-key" || r.Header.Get("Authorization") != "Bearer sample" {
			t.Errorf("incorrect tenant request")
		}
		w.Header().Set("X-Execution-ID", "known")
		w.WriteHeader(503)
		_, _ = w.Write([]byte(`{"error":"GUEST_UNAVAILABLE"}`))
	}))
	defer s.Close()
	c, e := NewSandboxClient(s.URL, func(context.Context) (string, error) { return "sample", nil }, nil)
	if e != nil {
		t.Fatal(e)
	}
	_, e = c.Exec(context.Background(), "box", "same-key", []string{"false"})
	var p *SandboxError
	if !errors.As(e, &p) || p.ExecutionID != "known" || p.Status != 503 {
		t.Fatal(e)
	}
}

func TestSandboxSubscriptionResumeAndExit(t *testing.T) {
	opened := 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		opened++
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1alpha1/sandboxes/box/executions/exec/events" {
			t.Errorf("unexpected subscription request %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		if r.Header.Get("Last-Event-ID") == "0" {
			_, _ = io.WriteString(w, "event: stderr\nid: 1\ndata: {\"type\":\"stderr\",\"cursor\":1,\"data\":\"YQ==\"}\n\n")
			return
		}
		if r.Header.Get("Last-Event-ID") != "1" {
			t.Error("missing resume cursor")
		}
		_, _ = io.WriteString(w, "id: 2\nevent: exit\ndata: {\"type\":\"exit\",\"cursor\":2,\"state\":\"Exited\",\"exitCode\":1}\n\nevent: end\ndata: {}\n\n")
	}))
	defer s.Close()
	c, err := NewSandboxClient(s.URL, func(context.Context) (string, error) { return "sample", nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	record := []SandboxEvent{}
	consume := func(event SandboxEvent) error {
		record = append(record, event)
		return nil
	}
	cursor, err := c.Subscribe(context.Background(), "box", "exec", 0, consume)
	if cursor != 1 || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("interrupted stream yielded %d %v", cursor, err)
	}
	cursor, err = c.Subscribe(context.Background(), "box", "exec", cursor, consume)
	if cursor != 2 || err != nil || opened != 2 || len(record) != 2 ||
		string(record[0].Data) != "a" || record[1].ExitCode == nil || *record[1].ExitCode != 1 {
		t.Fatalf("resumed stream yielded %d %v %#v", cursor, err, record)
	}
}

func TestSandboxBinaryFileChecksum(t *testing.T) {
	content := []byte{0, 0x80, 0xff}
	hash := fmt.Sprintf("%x", sha256.Sum256(content))
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1alpha1/sandboxes/box/files/nested/file" {
			t.Errorf("unexpected file path %s", r.URL.Path)
		}
		if r.Method == http.MethodPut {
			got, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Equal(got, content) || r.Header.Get("X-Content-SHA256") != hash || r.Header.Get("Content-Type") != "application/octet-stream" {
				t.Error("upload did not send binary data with a checksum")
			}
			_, _ = fmt.Fprintf(w, "{\"sha256\":%q}", hash)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Content-SHA256", hash)
		_, _ = w.Write(content)
	}))
	defer s.Close()
	c, err := NewSandboxClient(s.URL, func(context.Context) (string, error) { return "sample", nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	sha, err := c.WriteFile(context.Background(), "box", "nested/file", "write", content)
	if sha != hash || err != nil {
		t.Fatal(sha, err)
	}
	got, err := c.ReadFile(context.Background(), "box", "nested/file")
	if err != nil || !bytes.Equal(got, content) {
		t.Fatal(got, err)
	}
}
