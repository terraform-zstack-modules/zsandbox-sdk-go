package client

import (
	"context"
	"errors"
	wire "github.com/terraform-zstack-modules/zsandbox-sdk-go/internal/generated"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

type SourceReceipt = wire.SourceReceipt
type DeveloperCommand = wire.DeveloperCommand
type DeveloperResult = wire.DeveloperResult
type PreviewCommand = wire.PreviewCommand
type PreviewReceipt = wire.PreviewReceipt

var sourceRef = regexp.MustCompile("^[a-f0-9]{40}([a-f0-9]{24})?$")
var repositoryAlias = regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$")
var errDeveloper = errors.New("invalid developer request or receipt")

func developerError(e error, id string) error {
	var api *SandboxError
	if errors.As(e, &api) {
		if api.Status == 501 || api.Status == 404 {
			return &SandboxError{Status: api.Status, Code: "DEVELOPMENT_UNSUPPORTED"}
		}
		if api.Status == 401 || api.Status == 403 {
			return &SandboxError{Status: api.Status, Code: "FORBIDDEN"}
		}
		if api.Status >= 400 && api.Status < 500 {
			switch api.Code {
			case "CONFLICT", "LIMIT", "BUSY", "EXPIRED", "CURSOR_GAP", "INVALID_ARGUMENT", "INTEGRITY":
				return &SandboxError{Status: api.Status, Code: api.Code}
			}
			return &SandboxError{Status: api.Status, Code: "REJECTED"}
		}
		if readUUID.MatchString(api.ExecutionID) {
			id = api.ExecutionID
		}
	}
	if errors.Is(e, context.Canceled) {
		return context.Canceled
	}
	return &SandboxError{Code: "OUTCOME_UNKNOWN", ExecutionID: id}
}

func (c *SandboxClient) ImportSource(ctx context.Context, id, key, repository, commit string) (SourceReceipt, error) {
	var out SourceReceipt
	if !readUUID.MatchString(id) || !readKey.MatchString(key) || !repositoryAlias.MatchString(repository) || !sourceRef.MatchString(commit) {
		return out, errDeveloper
	}
	err := c.request(ctx, func(ctx context.Context, e ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.ImportSource(ctx, id, &wire.ImportSourceParams{IdempotencyKey: key}, wire.SourceImport{Repository: repository, Commit: commit}, e...)
	}, &out)
	if err != nil {
		return SourceReceipt{}, developerError(err, "")
	}
	if out.Repository != repository || out.Commit != commit || out.SandboxID != id || !digest64.MatchString(out.Sha256) {
		return SourceReceipt{}, errDeveloper
	}
	return out, nil
}

var digest64 = regexp.MustCompile("^[a-f0-9]{64}$")

// Developer sends a single frame. Recover a lost input acknowledgement using
// status and the observed sequence, without sending the bytes again.
func (c *SandboxClient) Developer(ctx context.Context, id, key string, d DeveloperCommand) (DeveloperResult, error) {
	var out DeveloperResult
	eid := ""
	if d.ExecutionID != nil {
		eid = *d.ExecutionID
	}
	start := d.Action == "open" || d.Action == "background"
	if !readUUID.MatchString(id) || !readKey.MatchString(key) || (!start && !readUUID.MatchString(eid)) || start && d.ExecutionID != nil {
		return out, errDeveloper
	}
	err := c.request(ctx, func(ctx context.Context, e ...wire.RequestEditorFn) (*http.Response, error) {
		e = append(e, func(_ context.Context, r *http.Request) error { r.GetBody = nil; return nil })
		return c.wire.DeveloperSession(ctx, id, &wire.DeveloperSessionParams{IdempotencyKey: key}, d, e...)
	}, &out)
	if err != nil {
		return DeveloperResult{}, developerError(err, eid)
	}
	if !readUUID.MatchString(out.ExecutionID) || eid != "" && out.ExecutionID != eid || out.Events == nil || len(out.Events) > 16 || len(out.Events) != 0 && d.Action != "poll" {
		return DeveloperResult{}, errDeveloper
	}
	cursor := int64(0)
	if d.After != nil {
		cursor = *d.After
	}
	for _, event := range out.Events {
		cursor++
		if event.Cursor != cursor {
			return DeveloperResult{}, errDeveloper
		}
	}
	switch out.State {
	case "Running", "Exited", "Cancelled", "TimedOut", "Unknown":
		return out, nil
	}
	return DeveloperResult{}, errDeveloper
}

func (c *SandboxClient) Preview(ctx context.Context, id, key string, d PreviewCommand) (PreviewReceipt, error) {
	var out PreviewReceipt
	if !readUUID.MatchString(id) || !readKey.MatchString(key) || !readUUID.MatchString(d.ExecutionID) {
		return out, errDeveloper
	}
	err := c.request(ctx, func(ctx context.Context, e ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.DeveloperPreview(ctx, id, &wire.DeveloperPreviewParams{IdempotencyKey: key}, d, e...)
	}, &out)
	if err != nil {
		var problem *SandboxError
		if d.Action == "open" && errors.As(err, &problem) && problem.Status == http.StatusNotFound && problem.Code == CodePreviewNotCreated {
			return PreviewReceipt{}, &SandboxError{Status: problem.Status, Code: problem.Code, ExecutionID: d.ExecutionID}
		}
		return PreviewReceipt{}, developerError(err, d.ExecutionID)
	}
	u, err := url.Parse(out.URL)
	if err != nil || u.Scheme != "https" || u.User != nil || !strings.HasPrefix(u.Hostname(), out.PreviewID+".") || u.RequestURI() != "/" || u.Fragment != "" || !readUUID.MatchString(out.PreviewID) || out.ExecutionID != d.ExecutionID || d.PreviewID != nil && out.PreviewID != *d.PreviewID {
		return PreviewReceipt{}, errDeveloper
	}
	return out, nil
}
