package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDiscovery(t *testing.T) {
	const id = "01900000-0000-7000-8000-000000000001"
	const at = "2026-12-20T00:00:00Z"
	const version = "sandbox-tpl-00000000000000000000000000000001"
	const template = `{"version":"` + version + `","state":"Published","artifactDigest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","available":false,"protocol":2,"vcpus":1,"memoryMiB":128,"diskBytes":64}`
	path, cursor, query := "src/lib", "+/=", "评审 +"
	atTime, _ := time.Parse(time.RFC3339, at)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer test" {
			t.Error("unexpected request")
		}
		name := strings.TrimPrefix(r.URL.Path, "/api/v1alpha1/")
		if name == "templates/"+version {
			io.WriteString(w, template)
			return
		}
		q := r.URL.Query()
		if q.Get("cursor") != cursor {
			t.Error("cursor corrupted")
		}
		extra, row := "", ""
		switch name {
		case "sandboxes/" + id + "/directory":
			if q.Get("path") != path {
				t.Error("wrong path")
			}
			row = `{"name":"empty","kind":"file","length":0}`
			extra = `,"version":"v","truncated":false`
		case "sandboxes/" + id + "/artifacts", "artifact-inbox":
			row = fmt.Sprintf(`{"artifactId":%q,"sandboxId":%q,"executionId":%q,"state":"Ready","guestGeneration":1,"permission":"metadata","length":0,"sha256":%q,"contentType":"text/plain","expiresAt":%q,"cleanupAttempts":0}`, id, id, id, strings.Repeat("a", 64), at)
		case "sandboxes/" + id + "/artifact-recipients":
			row = fmt.Sprintf(`{"applicationId":%q,"expiresAt":%q}`, id, at)
		case "workspaces":
			if q.Get("name") != query || q.Get("sandboxId") != id {
				t.Error("workspace filter corrupted")
			}
			row = fmt.Sprintf(`{"workspaceId":%q,"phase":"Idle","versionCount":0,"lease":0,"displayName":%q,"templateVersion":%q}`, id, query, version)
		case "templates":
			if q.Get("q") != query {
				t.Error("catalog filter corrupted")
			}
			row = template
		case "template-builds":
			if q.Get("start") != at {
				t.Error("time filter")
			}
			row = fmt.Sprintf(`{"buildId":%q,"state":"Queued","createdAt":%q}`, id, at)
		case "template-builds/" + id + "/logs":
			extra = `,"evidenceMissing":false,"redacted":true`
			row = fmt.Sprintf(`{"stage":"build","reason":"OK","at":%q}`, at)
		case "templates/" + version + "/tags":
			row = fmt.Sprintf(`{"tag":"dev","revision":1,"reason":"remove","version":"","previous":%q,"at":%q}`, version, at)
		default:
			t.Error(name)
		}
		fmt.Fprintf(w, `{"asOf":%q,"items":[%s],"hasMore":true,"nextCursor":"n"%s}`, at, row, extra)
	}))
	defer s.Close()
	c, err := NewSandboxClient(s.URL, func(context.Context) (string, error) { return "test", nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	d, err := c.Directory(ctx, id, DirectoryQuery{Path: &path, Cursor: &cursor})
	if err != nil || d.NextCursor != "n" || !d.HasMore || *d.Items[0].Length != 0 {
		t.Fatal(d, err)
	}
	if _, err := c.Artifacts(ctx, id, ArtifactsQuery{Cursor: &cursor}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ArtifactRecipients(ctx, id, ArtifactRecipientsQuery{Cursor: &cursor}); err != nil {
		t.Fatal(err)
	}
	if a, err := c.ArtifactInbox(ctx, ArtifactInboxQuery{Cursor: &cursor}); err != nil || a.Items[0].Permission != "metadata" {
		t.Fatal(a, err)
	}
	if w, err := c.Workspaces(ctx, WorkspacesQuery{SandboxID: ptrID(id), Name: &query, Cursor: &cursor}); err != nil || w.Items[0].DisplayName != query {
		t.Fatal(w, err)
	}
	if _, err := c.Templates(ctx, TemplatesQuery{Q: &query, Cursor: &cursor}); err != nil {
		t.Fatal(err)
	}
	if v, err := c.Template(ctx, version); err != nil || *v.Available {
		t.Fatal(v, err)
	}
	if _, err := c.TemplateBuilds(ctx, TemplateBuildsQuery{Start: &atTime, Cursor: &cursor}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.TemplateBuildLogs(ctx, id, TemplateBuildLogsQuery{Cursor: &cursor}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.TemplateTags(ctx, version, TemplateTagsQuery{Cursor: &cursor}); err != nil {
		t.Fatal(err)
	}
}
func ptrID(s string) *string { return &s }

func TestDiscoveryFailures(t *testing.T) {
	for _, body := range []string{`{}`, `{"asOf":"2026-12-20T00:00:00Z","items":[]}`, `{"asOf":"2026-12-20T00:00:00Z","items":[],"hasMore":true}`, `{"asOf":"2026-12-20T00:00:00Z","items":[{"phase":"Mystery","lease":0,"workspaceId":"w","templateVersion":"v","versionCount":0}],"hasMore":false}`} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, body) }))
		c, _ := NewSandboxClient(s.URL, func(context.Context) (string, error) { return "test", nil }, nil)
		if _, err := c.Workspaces(context.Background(), WorkspacesQuery{}); !errors.Is(err, ErrIntegrity) {
			t.Errorf("invalid reply accepted: %v", err)
		}
		s.Close()
	}
	c, _ := NewSandboxClient("https://example.invalid", func(context.Context) (string, error) { return "test", nil }, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.TemplateBuilds(ctx, TemplateBuildsQuery{}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := c.SubmitWorkspace(context.Background(), "k", WorkspaceIntent{Action: "clone", DisplayName: ptrID("bad")}); !errors.Is(err, ErrConsoleQuery) {
		t.Fatal(err)
	}
}

func TestWorkspaceContinuity(t *testing.T) {
	const id = "01900000-0000-7000-8000-000000000001"
	const instant = "2026-12-20T00:00:00.123456Z"
	const latest = `"serverTime":"` + instant + `","renewable":false,"renewalReason":"QUOTA","lastLease":0,"sourceVersionId":"` + id + `",`
	for _, fields := range []string{"", latest} {
		row := `{` + fields + `"workspaceId":"` + id + `","templateVersion":"v","phase":"Idle","versionCount":1,"lease":1,"versions":[{"versionId":"` + id + `","sourceLease":0}]}`
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" {
				t.Error("unexpected automatic write")
			}
			if strings.HasSuffix(r.URL.Path, "/workspaces") {
				io.WriteString(w, `{"asOf":"`+instant+`","items":[`+row+`],"hasMore":false}`)
				return
			}
			io.WriteString(w, row)
		}))
		defer s.Close()
		c, e := NewSandboxClient(s.URL, func(context.Context) (string, error) { return "test", nil }, nil)
		if e != nil {
			t.Fatal(e)
		}
		v, e := c.Workspace(context.Background(), id)
		if e != nil {
			t.Fatal(e)
		}
		page, e := c.Workspaces(context.Background(), WorkspacesQuery{})
		if e != nil || len(page.Items) != 1 {
			t.Fatal(e)
		}
		item := page.Items[0]
		if fields == "" {
			if item.ServerTime != nil || v.ServerTime != nil || item.Renewable != nil || v.Renewable != nil {
				t.Fatal("missing fields became known")
			}
		} else if v.ServerTime == nil || item.ServerTime == nil || !item.ServerTime.Equal(*v.ServerTime) || item.ServerTime.UTC().Format(time.RFC3339Nano) != instant || v.Renewable == nil || *v.Renewable || item.Renewable == nil || *item.Renewable || item.LastLease == nil || *item.LastLease != 0 || v.Versions[0].SourceLease == nil || *v.Versions[0].SourceLease != 0 {
			t.Fatal("lost workspace continuity")
		}
	}
}

func TestCreateOnlyFence(t *testing.T) {
	const id = "01900000-0000-7000-8000-000000000001"
	for _, editor := range []string{"null", `{"protocol":2,"createOnly":true,"generation":1,"sandboxId":"` + id + `"}`, `{"protocol":1,"createOnly":true,"generation":2,"sandboxId":"` + id + `"}`, `{"protocol":1,"createOnly":false,"generation":1,"sandboxId":"` + id + `"}`} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || !strings.HasSuffix(r.URL.Path, "/directory") {
				t.Error("unsafe write")
			}
			fmt.Fprintf(w, `{"asOf":"2026-12-20T00:00:00Z","items":[],"hasMore":false,"truncated":false,"version":"a","editor":%s}`, editor)
		}))
		c, _ := NewSandboxClient(s.URL, func(context.Context) (string, error) { return "test", nil }, nil)
		_, err := c.CreateFile(context.Background(), id, "a", "original", 1, []byte("abc"))
		s.Close()
		var problem *SandboxError
		if !errors.As(err, &problem) || (problem.Code != "EDITOR_UNSUPPORTED" && problem.Code != "STALE_GENERATION") {
			t.Fatalf("expected fence, got %v", err)
		}
	}
}

func TestDirectoryCheck(t *testing.T) {
	version, generation := strings.Repeat("a", 64), int64(7)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Method != "GET" || q.Get("generation") != "7" || q.Get("checkVersion") != version || len(q) != 2 {
			t.Error("wrong scope", q)
		}
		fmt.Fprintf(w, `{"items":[],"version":%q,"change":"unchanged","truncated":false,"hasMore":false,"asOf":"2026-12-19T00:00:00Z"}`, version)
	}))
	defer s.Close()
	c, _ := NewSandboxClient(s.URL, func(context.Context) (string, error) { return "test", nil }, nil)
	query := DirectoryQuery{CheckVersion: &version, Generation: &generation}
	const id = "01900000-0000-7000-8000-000000000001"
	v, err := c.Directory(context.Background(), id, query)
	if err != nil || v.Change != "unchanged" {
		t.Fatal(v, err)
	}
	query.Cursor = &version
	if _, err = c.Directory(context.Background(), id, query); err != ErrConsoleQuery {
		t.Fatal(err)
	}
}
