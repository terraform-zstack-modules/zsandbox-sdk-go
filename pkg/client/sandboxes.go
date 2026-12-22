// SandboxClient uses the zsvirt tenant API. Its credentials never enter a guest.
package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/terraform-zstack-modules/zsandbox-sdk-go/internal/generated"
)

const SandboxFileLimit = 8 << 20

const sandboxFileTimeout = 165 * time.Second

type SandboxClient struct {
	wire     *generated.Client
	token    func(context.Context) (string, error)
	readOnly bool
}
type SandboxReceipt struct {
	SandboxID   string `json:"sandboxId"`
	OperationID string `json:"operationId"`
}
type SandboxConnection struct {
	Ready           bool `json:"ready"`
	ProtocolVersion int  `json:"protocolVersion"`
}
type SandboxDescription struct {
	LifecycleKind     *generated.AgentSandboxMetadataLifecycleKind `json:"lifecycleKind,omitempty"`
	Continuity        *generated.AgentSandboxMetadataContinuity    `json:"continuity,omitempty"`
	CostSource        *generated.AgentSandboxMetadataCostSource    `json:"costSource,omitempty"`
	ConnectAction     *ActionDecision                              `json:"connectAction,omitempty"`
	WorkspaceAction   *ActionDecision                              `json:"workspaceAction,omitempty"`
	DestroyAction     *ActionDecision                              `json:"destroyAction,omitempty"`
	CreatedAt         *time.Time                                   `json:"createdAt,omitempty"`
	Quality           string                                       `json:"quality,omitempty"`
	Generation        *int64                                       `json:"generation,omitempty"`
	VCPUs             *int64                                       `json:"vcpus,omitempty"`
	MemoryMiB         *int64                                       `json:"memoryMiB,omitempty"`
	DiskBytes         *int64                                       `json:"diskBytes,omitempty"`
	Metadata          map[string]string                            `json:"metadata,omitempty"`
	SandboxID         string                                       `json:"sandboxId"`
	TemplateVersion   string                                       `json:"templateVersion"`
	Reference         string                                       `json:"reference"`
	ExpiresAt         *time.Time                                   `json:"expiresAt"`
	ObservedAt        *time.Time                                   `json:"observedAt"`
	ReclaimedAt       *time.Time                                   `json:"reclaimedAt"`
	RuntimeState      string                                       `json:"runtimeState"`
	State             string                                       `json:"state"`
	RevocationState   string                                       `json:"revocationState"`
	AdmissionClosedAt *time.Time                                   `json:"admissionClosedAt,omitempty"`
}

// DestroyConfirmed reports that the Sandbox was fully reclaimed or that its
// original creation intent was confirmed closed before admission.
func (d SandboxDescription) DestroyConfirmed() bool {
	switch d.State {
	case "Destroyed":
		return d.ReclaimedAt != nil
	case "Expired":
		return d.ReclaimedAt != nil || d.AdmissionClosedAt != nil
	default:
		return false
	}
}

type SandboxCreateOptions struct {
	TemplateVersion string `json:"templateVersion"`
	TTLSeconds      *int   `json:"ttlSeconds,omitempty"`
	Reference       string `json:"reference,omitempty"`
}
type SandboxExecution struct {
	ExecutionID string `json:"executionId"`
	ExitCode    int    `json:"exitCode"`
	State       string `json:"state"`
	StartedAtMS int64  `json:"startedAtMS"`
	EndedAtMS   *int64 `json:"endedAtMS"`
	Stdout      string `json:"stdout"`
	Stderr      string `json:"stderr"`
	TimedOut    bool   `json:"timedOut"`
	Truncated   bool   `json:"truncated"`
}
type SandboxEvent struct {
	Cursor    uint64 `json:"cursor"`
	Type      string `json:"type"`
	Data      []byte `json:"data,omitempty"`
	State     string `json:"state,omitempty"`
	ExitCode  *int   `json:"exitCode,omitempty"`
	EndedAtMS *int64 `json:"endedAtMS,omitempty"`
}

type SandboxCreateError struct {
	RequestKey string
	Err        error
}

func (e *SandboxCreateError) Error() string {
	return fmt.Sprintf("sandbox create (request key %q): %v", e.RequestKey, e.Err)
}
func (e *SandboxCreateError) Unwrap() error { return e.Err }

// Service error codes are distinct from successful operation state names.
// Disk recovery requires an explicit new intent after a rejected memory wake.
const (
	CodePreviewNotCreated    = "PREVIEW_NOT_CREATED"
	CodePreviewUnconfirmed   = "PREVIEW_UNCONFIRMED"
	CodeDiskRequired         = "DISK_REQUIRED"
	CodeTemplateUnavailable  = "TEMPLATE_UNAVAILABLE"
	CodeDirectoryUnsupported = "DIRECTORY_UNSUPPORTED"
	CodeWorkspaceFenced      = "WORKSPACE_FENCED"
	CodeWorkspaceConflict    = "WORKSPACE_CONFLICT"
)

type SandboxError struct {
	Status            int
	Code, ExecutionID string
	ObservedAt        *time.Time
}

func (e *SandboxError) Error() string {
	if e.ObservedAt != nil {
		return fmt.Sprintf("sandbox request failed (%d %s, execution %s, last observed %s)", e.Status, e.Code, e.ExecutionID, e.ObservedAt.Format(time.RFC3339Nano))
	}
	return fmt.Sprintf("sandbox request failed (%d %s, execution %s)", e.Status, e.Code, e.ExecutionID)
}

func NewSandboxClient(endpoint string, token func(context.Context) (string, error), transport http.RoundTripper) (*SandboxClient, error) {
	u, e := url.Parse(endpoint)
	if e != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" || token == nil {
		return nil, errors.New("invalid sandbox endpoint or credential provider")
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || ip != nil && ip.IsLoopback())) {
		return nil, errors.New("sandbox requires HTTPS or a loopback development endpoint")
	}
	wire, err := generated.NewClient(strings.TrimRight(endpoint, "/"))
	if err != nil {
		return nil, err
	}
	client := &SandboxClient{
		wire:  wire,
		token: token,
	}
	wire.Client = sandboxDoer{&http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	return client, nil
}

// ReadOnly returns a copy that rejects writes before looking up credentials.
func (c *SandboxClient) ReadOnly() *SandboxClient {
	clone := *c
	clone.readOnly = true
	return &clone
}

type sandboxDoer struct{ client *http.Client }

func (d sandboxDoer) Do(r *http.Request) (*http.Response, error) {
	res, err := d.client.Do(r)
	if err != nil {
		return nil, err
	}
	if res.StatusCode/100 == 2 {
		return res, nil
	}
	defer res.Body.Close()
	var problem struct {
		generated.AgentSandboxError
		Code string `json:"code"`
	}
	raw, readErr := io.ReadAll(io.LimitReader(res.Body, 8193))
	if readErr != nil || len(raw) > 8192 || json.Unmarshal(raw, &problem) != nil {
		return nil, &SandboxError{Status: res.StatusCode, Code: "INVALID_REPLY"}
	}
	if problem.Error == "" && (problem.Code == CodePreviewNotCreated || problem.Code == CodePreviewUnconfirmed) {
		return nil, &SandboxError{Status: res.StatusCode, Code: "INVALID_REPLY"}
	}
	if problem.Error == "" {
		problem.Error = problem.Code
	}
	eid := res.Header.Get("X-Execution-ID")
	if eid == "" {
		eid = value(problem.ExecutionID)
	}
	return nil, &SandboxError{Status: res.StatusCode, Code: problem.Error, ExecutionID: eid, ObservedAt: problem.ObservedAt}
}

func (c *SandboxClient) edit(accept string, file bool) generated.RequestEditorFn {
	return func(ctx context.Context, r *http.Request) error {
		if c.readOnly && r.Method != http.MethodGet {
			return errors.New("sandbox client is read-only")
		}
		if file {
			// The server uses a tail wildcard for nested workspace names.
			r.URL.RawPath = ""
		}
		token, err := c.token(ctx)
		if err != nil {
			return err
		}
		if token == "" {
			return errors.New("missing sandbox credential")
		}
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Accept", accept)
		return nil
	}
}

func requireSegments(segments ...string) error {
	for _, segment := range segments {
		if segment == "" || segment == "." || segment == ".." || strings.ContainsAny(segment, "/\\") {
			return errors.New("invalid sandbox path segment")
		}
	}
	return nil
}

func value[T any](p *T) (v T) {
	if p != nil {
		return *p
	}
	return v
}

type jsonCall func(context.Context, ...generated.RequestEditorFn) (*http.Response, error)

func (c *SandboxClient) request(ctx context.Context, call jsonCall, out any) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	res, err := call(ctx, c.edit("application/json", false))
	if err != nil {
		return err
	}
	defer res.Body.Close()
	return readSandboxJSON(res, out)
}

func readSandboxJSON(res *http.Response, out any) error {
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, (8<<20)+1)).Decode(out); err != nil {
		if eid := res.Header.Get("X-Execution-ID"); eid != "" {
			return &SandboxError{Status: res.StatusCode, Code: "OUTCOME_UNKNOWN", ExecutionID: eid}
		}
		return err
	}
	return nil
}

func (c *SandboxClient) Create(ctx context.Context, template, key string) (SandboxReceipt, error) {
	return c.CreateWithOptions(ctx, SandboxCreateOptions{TemplateVersion: template}, key)
}

func (c *SandboxClient) CreateWithOptions(ctx context.Context, options SandboxCreateOptions, key string) (SandboxReceipt, error) {
	body := generated.AgentSandboxCreate{TemplateVersion: options.TemplateVersion, TTLSeconds: options.TTLSeconds}
	if options.Reference != "" {
		body.Reference = &options.Reference
	}
	var receipt generated.AgentSandboxReceipt
	err := c.request(ctx, func(ctx context.Context, edit ...generated.RequestEditorFn) (*http.Response, error) {
		return c.wire.CreateAgentSandbox(ctx, &generated.CreateAgentSandboxParams{IdempotencyKey: key}, body, edit...)
	}, &receipt)
	if err != nil {
		return SandboxReceipt{SandboxID: receipt.SandboxID, OperationID: receipt.OperationID}, &SandboxCreateError{key, err}
	}
	return SandboxReceipt{SandboxID: receipt.SandboxID, OperationID: receipt.OperationID}, nil
}

func description(m generated.AgentSandboxMetadata) SandboxDescription {
	return SandboxDescription{
		LifecycleKind: m.LifecycleKind, Continuity: m.Continuity, CostSource: m.CostSource, CreatedAt: m.CreatedAt, Quality: value(m.Quality), Generation: m.Generation, VCPUs: m.Vcpus,
		MemoryMiB: m.MemoryMiB, DiskBytes: m.DiskBytes, Metadata: value(m.Metadata),
		SandboxID: m.SandboxID, TemplateVersion: m.TemplateVersion, Reference: value(m.Reference),
		ExpiresAt: m.ExpiresAt, ObservedAt: m.ObservedAt, ReclaimedAt: m.ReclaimedAt, AdmissionClosedAt: m.AdmissionClosedAt,
		RuntimeState: m.RuntimeState, State: string(m.State), RevocationState: string(value(m.RevocationState)),
	}
}

func (c *SandboxClient) Get(ctx context.Context, id string) (SandboxDescription, error) {
	if err := requireSegments(id); err != nil {
		return SandboxDescription{}, err
	}
	var result generated.AgentSandboxMetadata
	err := c.request(ctx, func(ctx context.Context, edit ...generated.RequestEditorFn) (*http.Response, error) {
		return c.wire.GetAgentSandbox(ctx, id, edit...)
	}, &result)
	return description(result), err
}

func (c *SandboxClient) List(ctx context.Context, reference string, limit, offset int) ([]SandboxDescription, error) {
	params := generated.ListAgentSandboxesParams{Limit: &limit, Offset: &offset}
	if reference != "" {
		params.Reference = &reference
	}
	var result struct {
		Items []generated.AgentSandboxMetadata
	}
	err := c.request(ctx, func(ctx context.Context, edit ...generated.RequestEditorFn) (*http.Response, error) {
		return c.wire.ListAgentSandboxes(ctx, &params, edit...)
	}, &result)
	var items []SandboxDescription
	if result.Items != nil {
		items = make([]SandboxDescription, 0, len(result.Items))
	}
	for _, item := range result.Items {
		items = append(items, description(item))
	}
	return items, err
}

func (c *SandboxClient) Connect(ctx context.Context, id string) (SandboxConnection, error) {
	if err := requireSegments(id); err != nil {
		return SandboxConnection{}, err
	}
	var result generated.AgentSandboxConnection
	err := c.request(ctx, func(ctx context.Context, edit ...generated.RequestEditorFn) (*http.Response, error) {
		return c.wire.ConnectAgentSandbox(ctx, id, edit...)
	}, &result)
	return SandboxConnection{Ready: result.Ready, ProtocolVersion: result.ProtocolVersion}, err
}

func (c *SandboxClient) WaitReady(ctx context.Context, id string) error {
	for {
		v, e := c.Connect(ctx, id)
		if e == nil && v.Ready && v.ProtocolVersion == 2 {
			return nil
		}
		var p *SandboxError
		if e != nil && (!errors.As(e, &p) || p.Status != 503) {
			return e
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}
func (c *SandboxClient) WriteFile(ctx context.Context, id, name, key string, data []byte) (string, error) {
	if len(data) > SandboxFileLimit {
		return "", errors.New("file exceeds 8 MiB")
	}
	digest := sha256.Sum256(data)
	return c.UploadFile(ctx, id, name, key, hex.EncodeToString(digest[:]), bytes.NewReader(data))
}

// CreateFile only creates an absent path on the selected generation.
// A retry must retain the generation, body and key. Never fall back to WriteFile.
func (c *SandboxClient) CreateFile(ctx context.Context, id, name, key string, generation int64, data []byte) (string, error) {
	if err := requireFile(id, name); err != nil {
		return "", err
	}
	if len(data) > 64<<10 || generation <= 0 || key == "" {
		return "", errors.New("expected a key, positive generation and at most 65536 bytes")
	}
	ctx, cancel := context.WithTimeout(ctx, sandboxFileTimeout)
	defer cancel()
	page, err := c.Directory(ctx, id, DirectoryQuery{})
	if err != nil {
		return "", err
	}
	e := page.Editor
	if e == nil || e.Protocol != 1 || e.SandboxID != id || !e.CreateOnly {
		return "", &SandboxError{Status: 501, Code: "EDITOR_UNSUPPORTED"}
	}
	if e.Generation != generation {
		return "", &SandboxError{Status: 409, Code: "STALE_GENERATION"}
	}
	body := generated.AgentSandboxFile{Content: append([]byte{}, data...), CreateAtGeneration: generation}
	res, err := c.wire.WriteAgentSandboxFile(ctx, id, name, &generated.WriteAgentSandboxFileParams{IdempotencyKey: key}, body, c.edit("application/json", true))
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	var receipt generated.AgentSandboxDigest
	if err = readSandboxJSON(res, &receipt); err != nil {
		return "", err
	}
	if receipt.Sha256 != fmt.Sprintf("%x", sha256.Sum256(data)) {
		return "", ErrIntegrity
	}
	return receipt.Sha256, nil
}

// UploadFile uploads a stream with a caller-supplied SHA-256 checksum. The server
// atomically accepts it only after reading and validating the entire body.
func (c *SandboxClient) UploadFile(ctx context.Context, id, name, key, sha string, data io.Reader) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, sandboxFileTimeout)
	defer cancel()
	if err := requireFile(id, name); err != nil {
		return "", err
	}
	params := generated.WriteAgentSandboxFileParams{IdempotencyKey: key, XContentSHA256: &sha}
	res, err := c.wire.WriteAgentSandboxFileWithBody(ctx, id, name, &params,
		"application/octet-stream", io.LimitReader(data, SandboxFileLimit+1), c.edit("application/json", true))
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	var receipt generated.AgentSandboxDigest
	err = readSandboxJSON(res, &receipt)
	if err == nil && receipt.Sha256 != sha {
		return "", errors.New("sandbox file receipt checksum mismatch")
	}
	return receipt.Sha256, err
}

func requireFile(id, name string) error {
	if err := requireSegments(id); err != nil {
		return err
	}
	return requireSegments(strings.Split(name, "/")...)
}

func (c *SandboxClient) ReadFile(ctx context.Context, id, name string) ([]byte, error) {
	var buffer bytes.Buffer
	if err := c.DownloadFile(ctx, id, name, &buffer); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

// DownloadFile checks the response length and checksum. A failed download may
// have written bytes to dst, so callers should publish the output after success.
func (c *SandboxClient) DownloadFile(ctx context.Context, id, name string, dst io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, sandboxFileTimeout)
	defer cancel()
	if err := requireFile(id, name); err != nil {
		return err
	}
	res, err := c.wire.ReadAgentSandboxFile(ctx, id, name, c.edit("application/octet-stream", true))
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if media, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type")); media != "application/octet-stream" {
		return errors.New("unexpected sandbox download content type")
	}
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, hash), io.LimitReader(res.Body, SandboxFileLimit))
	if err != nil {
		return err
	}
	if n == SandboxFileLimit {
		if _, err = io.ReadFull(res.Body, make([]byte, 1)); err != io.EOF {
			return errors.New("sandbox download exceeds 8 MiB or was interrupted")
		}
	}
	if hex.EncodeToString(hash.Sum(nil)) != res.Header.Get("X-Content-SHA256") {
		return errors.New("sandbox download checksum mismatch")
	}
	return nil
}

func execution(m generated.AgentSandboxExecution) SandboxExecution {
	return SandboxExecution{
		ExecutionID: m.ExecutionID, ExitCode: value(m.ExitCode), State: string(m.State),
		StartedAtMS: value(m.StartedAtMS), EndedAtMS: m.EndedAtMS,
		Stdout: m.Stdout, Stderr: m.Stderr, TimedOut: m.TimedOut, Truncated: m.Truncated,
	}
}

func (c *SandboxClient) StartExecution(ctx context.Context, id, key string, argv []string) (SandboxExecution, error) {
	if err := requireSegments(id); err != nil {
		return SandboxExecution{}, err
	}
	var result generated.AgentSandboxExecution
	err := c.request(ctx, func(ctx context.Context, edit ...generated.RequestEditorFn) (*http.Response, error) {
		return c.wire.ExecuteAgentSandboxCommand(ctx, id, &generated.ExecuteAgentSandboxCommandParams{IdempotencyKey: key},
			generated.AgentSandboxCommand{Argv: argv}, edit...)
	}, &result)
	return execution(result), err
}

func (c *SandboxClient) Exec(ctx context.Context, id, key string, argv []string) (SandboxExecution, error) {
	result, err := c.StartExecution(ctx, id, key, argv)
	if err != nil || result.State != "Running" {
		return result, err
	}
	return c.WaitExecution(ctx, id, result.ExecutionID)
}

func (c *SandboxClient) WaitExecution(ctx context.Context, id, eid string) (SandboxExecution, error) {
	for {
		result, err := c.Execution(ctx, id, eid)
		if err != nil || result.State != "Running" {
			if result.ExecutionID == "" {
				result.ExecutionID = eid
			}
			return result, err
		}
		select {
		case <-ctx.Done():
			return result, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func (c *SandboxClient) Execution(ctx context.Context, id, eid string) (SandboxExecution, error) {
	if err := requireSegments(id, eid); err != nil {
		return SandboxExecution{}, err
	}
	var result generated.AgentSandboxExecution
	err := c.request(ctx, func(ctx context.Context, edit ...generated.RequestEditorFn) (*http.Response, error) {
		return c.wire.GetAgentSandboxExecution(ctx, id, eid, edit...)
	}, &result)
	return execution(result), err
}

func (c *SandboxClient) CancelExecution(ctx context.Context, id, eid, key string) (SandboxExecution, error) {
	if err := requireSegments(id, eid); err != nil {
		return SandboxExecution{}, err
	}
	var result generated.AgentSandboxExecution
	err := c.request(ctx, func(ctx context.Context, edit ...generated.RequestEditorFn) (*http.Response, error) {
		return c.wire.CancelAgentSandboxExecution(ctx, id, eid, &generated.CancelAgentSandboxExecutionParams{IdempotencyKey: key}, edit...)
	}, &result)
	return execution(result), err
}

// Subscribe returns the last event processed by consume. An interrupted
// subscription can be reopened at that cursor without starting another command.
func (c *SandboxClient) Subscribe(ctx context.Context, id, eid string, after uint64, consume func(SandboxEvent) error) (uint64, error) {
	if err := requireSegments(id, eid); err != nil {
		return after, err
	}
	res, err := c.wire.SubscribeAgentSandboxExecution(ctx, id, eid,
		&generated.SubscribeAgentSandboxExecutionParams{LastEventID: &after}, c.edit("text/event-stream", false))
	if err != nil {
		return after, err
	}
	defer res.Body.Close()
	if media, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type")); media != "text/event-stream" {
		return after, errors.New("unexpected sandbox event content type")
	}
	scanner := bufio.NewScanner(res.Body)
	var idField, eventField, data string
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case line == "" && eventField == "end":
			return after, nil
		case line == "" && data != "":
			var event SandboxEvent
			if err := json.Unmarshal([]byte(data), &event); err != nil || event.Cursor != after+1 ||
				strconv.FormatUint(event.Cursor, 10) != idField || event.Type != eventField {
				return after, errors.New("sandbox event cursor gap or invalid frame")
			}
			if err := consume(event); err != nil {
				return after, err
			}
			after = event.Cursor
			idField, eventField, data = "", "", ""
		case strings.HasPrefix(line, "id: "):
			idField = strings.TrimPrefix(line, "id: ")
		case strings.HasPrefix(line, "event: "):
			eventField = strings.TrimPrefix(line, "event: ")
		case strings.HasPrefix(line, "data: "):
			data = strings.TrimPrefix(line, "data: ")
		}
	}
	if err := scanner.Err(); err != nil {
		return after, err
	}
	return after, io.ErrUnexpectedEOF
}

func (c *SandboxClient) Destroy(ctx context.Context, id, key string) error {
	if err := requireSegments(id); err != nil {
		return err
	}
	return c.request(ctx, func(ctx context.Context, edit ...generated.RequestEditorFn) (*http.Response, error) {
		return c.wire.DestroyAgentSandbox(ctx, id, &generated.DestroyAgentSandboxParams{IdempotencyKey: key}, edit...)
	}, nil)
}
