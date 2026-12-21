package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func deliveryClient(t *testing.T, handler http.HandlerFunc) *SandboxClient {
	t.Helper()
	s := httptest.NewServer(handler)
	t.Cleanup(s.Close)
	c, err := NewSandboxClient(s.URL, func(context.Context) (string, error) { return "synthetic", nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestPythonSessionReplay(t *testing.T) {
	seen := map[string]string{}
	closed := false
	c := deliveryClient(t, func(w http.ResponseWriter, r *http.Request) {
		k := r.Header.Get("Idempotency-Key")
		if !strings.HasPrefix(r.URL.Path, "/api/v1alpha1/sandboxes/box/python-sessions") || closed {
			http.Error(w, `{"error":"FORBIDDEN"}`, 403)
			return
		}
		if r.Method == "DELETE" {
			closed = true
		}
		if _, ok := seen[k]; !ok {
			seen[k] = fmt.Sprintf("e%d", len(seen))
			if k == "first" {
				return
			}
		}
		fmt.Fprintf(w, `{"executionId":%q,"state":"Exited","exitCode":0}`, seen[k])
	})
	ctx := context.Background()
	x, err := c.OpenPythonSession(ctx, "box", "open")
	if err != nil || x.ExecutionID != "e0" {
		t.Fatal(x, err)
	}
	eval := func(id, k string) (SandboxExecution, error) {
		return c.EvaluatePythonSession(ctx, id, x.ExecutionID, k, "x=42")
	}
	if _, err := eval("box", "first"); err == nil {
		t.Fatal("expected lost response")
	}
	for _, k := range []string{"first", "first", "second"} {
		y, err := eval("box", k)
		if err != nil || y.ExecutionID != seen[k] {
			t.Fatal(y, err)
		}
	}
	if _, err := eval("other", "cross"); err == nil {
		t.Fatal("cross-box accepted")
	}
	if _, err := c.ClosePythonSession(ctx, "box", x.ExecutionID, "close"); err != nil {
		t.Fatal(err)
	}
	if _, err := eval("box", "late"); err == nil {
		t.Fatal("closed session accepted")
	}
}

func TestResumeBothDirections(t *testing.T) {
	data := []byte("abcd")
	sum := digest(data)
	c := deliveryClient(t, func(w http.ResponseWriter, r *http.Request) {
		var action TransferAction
		if json.NewDecoder(r.Body).Decode(&action) != nil || r.Header.Get("Idempotency-Key") != "t" {
			t.Error("transfer request")
			return
		}
		switch action.Action {
		case "status":
			fmt.Fprintf(w, `{"transferId":"t","limits":{"chunkBytes":2},"files":[{"length":4,"confirmedOffset":2,"sha256":%q}]}`, sum)
		case "chunk":
			if *action.Offset != 2 {
				t.Errorf("offset %d", *action.Offset)
			}
			if strings.Contains(r.URL.Path, "upload") {
				if string(*action.Content) != "cd" || *action.Sha256 != digest(data[2:]) {
					t.Error("bad upload")
				}
				fmt.Fprint(w, `{"confirmedOffset":4}`)
			} else {
				fmt.Fprintf(w, `{"offset":2,"nextOffset":4,"content":"Y2Q=","length":2,"eof":true,"sha256":%q}`, digest(data[2:]))
			}
		case "commit":
			fmt.Fprintf(w, `{"length":4,"sha256":%q}`, sum)
		default:
			t.Error(action.Action)
		}
	})
	ctx := context.Background()
	if _, err := c.ResumeUpload(ctx, "box", "t", 0, strings.NewReader("abce")); !errors.Is(err, ErrIntegrity) {
		t.Fatal(err)
	}
	if _, err := c.ResumeUpload(ctx, "box", "t", 0, strings.NewReader("abcd")); err != nil {
		t.Fatal(err)
	}
	stage, err := os.CreateTemp(t.TempDir(), "stage")
	if err != nil {
		t.Fatal(err)
	}
	defer stage.Close()
	stage.WriteString("ab")
	if err = c.ResumeDownload(ctx, "box", "t", 0, stage); err != nil {
		t.Fatal(err)
	}
	stage.Seek(0, 0)
	b, _ := io.ReadAll(stage)
	if string(b) != "abcd" {
		t.Fatal(string(b))
	}
}

func TestArtifactDelivery(t *testing.T) {
	c := deliveryClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/access"):
			w.WriteHeader(204)
		case strings.HasSuffix(r.URL.Path, "/bad/content"):
			w.Header().Set("X-Content-SHA256", digest([]byte("42")))
			fmt.Fprint(w, "4")
		case strings.HasSuffix(r.URL.Path, "/denied/content"):
			http.Error(w, `{"error":"FORBIDDEN"}`, 403)
		case strings.HasSuffix(r.URL.Path, "/a/content"):
			w.Header().Set("X-Content-SHA256", digest([]byte("42")))
			fmt.Fprint(w, "42")
		default:
			fmt.Fprintf(w, `{"artifactId":"a","sandboxId":"box","length":2,"sha256":%q}`, digest([]byte("42")))
		}
	})
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		a, err := c.PublishArtifact(ctx, "box", "key", ArtifactInput{Length: 2, Sha256: digest([]byte("42"))})
		if err != nil || a.ArtifactID != "a" {
			t.Fatal(a, err)
		}
	}
	if _, err := c.GetArtifact(ctx, "box", "a"); err != nil {
		t.Fatal(err)
	}
	b, err := c.DownloadArtifact(ctx, "box", "a")
	if err != nil || string(b) != "42" {
		t.Fatal(err)
	}
	if err := c.ChangeArtifactAccess(ctx, "box", "a", ArtifactAccess{Action: "revoke", Recipient: "recipient"}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"bad", "denied"} {
		if b, err := c.DownloadArtifact(ctx, "box", id); err == nil || b != nil {
			t.Fatal("unsafe response")
		}
	}
}

type shortStage struct {
	*os.File
	writes int
}

func (s *shortStage) Write(b []byte) (int, error) {
	s.writes++
	if s.writes == 2 {
		b = b[:len(b)/2]
	}
	return s.File.Write(b)
}

func TestDownloadRewritesPartialChunk(t *testing.T) {
	data := []byte("abcdefghi")
	var offsets []int
	c := deliveryClient(t, func(w http.ResponseWriter, r *http.Request) {
		var a TransferAction
		if json.NewDecoder(r.Body).Decode(&a) != nil || r.Header.Get("Idempotency-Key") != "stable" {
			t.Error("transfer changed")
			return
		}
		if a.Action == "status" {
			fmt.Fprintf(w, `{"transferId":"stable","limits":{"chunkBytes":4},"files":[{"length":9,"sha256":%q}]}`, digest(data))
			return
		}
		off := *a.Offset
		offsets = append(offsets, off)
		chunk := data[off:min(off+4, len(data))]
		raw, _ := json.Marshal(chunk)
		fmt.Fprintf(w, `{"offset":%d,"nextOffset":%d,"content":%s,"sha256":%q}`, off, off+len(chunk), raw, digest(chunk))
	})
	f, err := os.CreateTemp(t.TempDir(), "partial")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	stage := &shortStage{File: f}
	resume := func() error { return c.ResumeDownload(context.Background(), "box", "stable", 0, stage) }
	if err := resume(); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal(err)
	}
	if _, err = f.WriteAt([]byte("XX"), 4); err != nil {
		t.Fatal(err)
	}
	if err := resume(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(f.Name())
	if err != nil || string(got) != string(data) || fmt.Sprint(offsets) != "[0 4 4 8]" {
		t.Fatal(string(got), offsets, err)
	}
	if err := resume(); err != nil || len(offsets) != 4 {
		t.Fatal("complete tail re-fetched", err)
	}
	if _, err = f.WriteAt([]byte("X"), 0); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(resume(), ErrIntegrity) {
		t.Fatal("bad prefix accepted")
	}
	if _, err = f.WriteAt([]byte("X"), 9); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(resume(), ErrIntegrity) {
		t.Fatal("overlong stage accepted")
	}
}
