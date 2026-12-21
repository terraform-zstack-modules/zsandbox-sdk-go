package client

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	wire "github.com/terraform-zstack-modules/zsandbox-sdk-go/internal/generated"
)

// Read operations return a single page. Keep the same filters with NextCursor.
type InventoryQuery = wire.QueryAgentSandboxesParams
type InventoryState = wire.QueryAgentSandboxesParamsState
type InventorySort = wire.QueryAgentSandboxesParamsSort
type InventoryOrder = wire.QueryAgentSandboxesParamsOrder
type ExecutionQuery = wire.ListAgentSandboxExecutionsParams
type LifecycleQuery = wire.ListAgentSandboxLifecycleParams
type LogQuery = wire.ListAgentSandboxLogsParams
type MetricsQuery = wire.ListAgentSandboxMetricsParams
type MetricStep = wire.ListAgentSandboxMetricsParamsStep

type ConsoleCapabilities struct {
	Revision   string            `json:"revision"`
	ServerTime time.Time         `json:"serverTime"`
	Features   map[string]bool   `json:"features"`
	Reasons    map[string]string `json:"reasons"`
}

// ActionDecision is an observation, never permission to bypass a write check.
// Missing or unknown decisions do not establish that an action is allowed.
type ActionDecision = wire.SandboxActionHint

type ConsolePage[T any] struct {
	Watermark     string          `json:"watermark,omitempty"`
	Expired       *bool           `json:"expired,omitempty"`
	Truncated     *bool           `json:"truncated,omitempty"`
	CreateAction  *ActionDecision `json:"createAction,omitempty"`
	AsOf          time.Time       `json:"asOf"`
	Items         []T             `json:"items"`
	Partial       bool            `json:"partial"`
	HasMore       bool            `json:"hasMore"`
	NextCursor    string          `json:"nextCursor,omitempty"`
	RetainedFrom  *time.Time      `json:"retainedFrom,omitempty"`
	CoverageStart *time.Time      `json:"coverageStart,omitempty"`
	Step          int             `json:"step,omitempty"`
}

type DiagnosticEvent struct {
	Sequence    string    `json:"sequence,omitempty"`
	At          time.Time `json:"at"`
	Kind        string    `json:"kind"`
	Generation  int64     `json:"generation"`
	Source      string    `json:"source,omitempty"`
	Level       string    `json:"level,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	ExecutionID string    `json:"executionId,omitempty"`
	State       string    `json:"state,omitempty"`
	ExitCode    *int      `json:"exitCode,omitempty"`
	Late        bool      `json:"late,omitempty"`
}

type NetworkLeg struct {
	Direction  string     `json:"direction"`
	Target     string     `json:"target"`
	Source     string     `json:"source"`
	Status     string     `json:"status"`
	ObservedAt *time.Time `json:"observedAt,omitempty"`
}
type NetworkDenial struct {
	At         time.Time `json:"at"`
	Generation int64     `json:"generation"`
	Reason     string    `json:"reason"`
	Source     string    `json:"source"`
}
type NetworkOperation struct {
	Unresolved bool       `json:"unresolved,omitempty"`
	Operation  string     `json:"operation"`
	Target     string     `json:"target"`
	Version    int64      `json:"version"`
	Source     string     `json:"source"`
	Status     string     `json:"status"`
	ExpiresAt  time.Time  `json:"expiresAt"`
	ObservedAt *time.Time `json:"observedAt,omitempty"`
}
type NetworkFacts struct {
	Operations  []NetworkOperation `json:"operations,omitempty"`
	Inbound     NetworkLeg         `json:"inbound"`
	Outbound    NetworkLeg         `json:"outbound"`
	LastDenial  *NetworkDenial     `json:"lastDenial,omitempty"`
	Unavailable []string           `json:"unavailable"`
}

type NetworkPolicy struct {
	Facts               *NetworkFacts `json:"facts,omitempty"`
	AsOf                time.Time     `json:"asOf"`
	ControlledRead      string        `json:"controlledRead"`
	ControlledReadUntil *time.Time    `json:"controlledReadUntil,omitempty"`
	Preview             string        `json:"preview"`
	PreviewUntil        *time.Time    `json:"previewUntil,omitempty"`
	DNS                 string        `json:"dns"`
	Proxy               string        `json:"proxy"`
	Domains             []string      `json:"domains,omitempty"`
}

// Nil counters are unobserved. A measured zero has a non-nil pointer.
type MetricSample struct {
	SandboxID        string     `json:"sandboxId"`
	SampledAt        *time.Time `json:"sampledAt,omitempty"`
	Generation       int64      `json:"generation"`
	Quality          string     `json:"quality"`
	Source           string     `json:"source"`
	CPUPercent       *float64   `json:"cpuPercent"`
	MemoryBytes      *float64   `json:"memoryBytes"`
	DiskBytes        *float64   `json:"diskBytes"`
	CPUPeak          *float64   `json:"cpuPeak"`
	MemoryPeak       *float64   `json:"memoryPeak"`
	DiskPeak         *float64   `json:"diskPeak"`
	MemoryTotalBytes *int64     `json:"memoryTotalBytes,omitempty"`
	DiskTotalBytes   *int64     `json:"diskTotalBytes,omitempty"`
	Valid            int        `json:"valid"`
	Expected         int        `json:"expected"`
	CPUValid         int        `json:"cpuValid"`
}

type LatestSamples struct {
	AsOf  time.Time      `json:"asOf"`
	Items []MetricSample `json:"items"`
}

type ProjectLimit struct {
	Resource  string `json:"resource"`
	Held      int64  `json:"held"`
	Source    string `json:"source"`
	Limit     *int64 `json:"limit"`
	Remaining *int64 `json:"remaining"`
}

type ConcurrencyPoint struct {
	At      time.Time `json:"at"`
	Running *int64    `json:"running"`
	Unknown *int64    `json:"unknown"`
}

type ProjectConcurrency struct {
	AsOf       time.Time          `json:"asOf"`
	ObservedAt *time.Time         `json:"observedAt,omitempty"`
	Project    string             `json:"project"`
	Coverage   *float64           `json:"coverage"`
	Running    *int64             `json:"running"`
	Unknown    *int64             `json:"unknown"`
	Peak       *int64             `json:"peak"`
	Items      []ConcurrencyPoint `json:"items"`
	Limits     []ProjectLimit     `json:"limits"`
}

var ErrConsoleQuery = errors.New("invalid Sandbox console query")

func (c *SandboxClient) Capabilities(ctx context.Context) (ConsoleCapabilities, error) {
	var v ConsoleCapabilities
	err := c.request(ctx, c.wire.GetSandboxCapabilities, &v)
	if err == nil && (v.Revision == "" || v.ServerTime.IsZero() || v.Features == nil) {
		return ConsoleCapabilities{}, ErrIntegrity
	}
	return v, err
}

func readConsolePage[T any](ctx context.Context, c *SandboxClient, after *string, call jsonCall) (ConsolePage[T], error) {
	var page ConsolePage[T]
	if err := c.request(ctx, call, &page); err != nil {
		return ConsolePage[T]{}, err
	}
	// Cursor pages move back in history. After pages move forward using
	// watermark even when there is nothing to fetch on the next poll.
	if page.Items == nil || page.AsOf.IsZero() ||
		after == nil && page.HasMore != (page.NextCursor != "") ||
		after != nil && (page.NextCursor != "" || page.Watermark == "") {
		return ConsolePage[T]{}, ErrIntegrity
	}
	return page, ctx.Err()
}

func (c *SandboxClient) Inventory(ctx context.Context, q InventoryQuery) (ConsolePage[SandboxDescription], error) {
	if q.Cursor != nil && q.Offset != nil ||
		q.SandboxID != nil && !readUUID.MatchString(*q.SandboxID) ||
		q.Sort != nil && *q.Sort != "createdAt" && *q.Sort != "expiresAt" ||
		q.Order != nil && *q.Order != "asc" && *q.Order != "desc" {
		return ConsolePage[SandboxDescription]{}, ErrConsoleQuery
	}
	return readConsolePage[SandboxDescription](ctx, c, nil, func(ctx context.Context, edit ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.QueryAgentSandboxes(ctx, &q, edit...)
	})
}

func (c *SandboxClient) diagnosticPage(ctx context.Context, id string, cursor, after, executionID *string, generation *int64, call jsonCall) (ConsolePage[DiagnosticEvent], error) {
	if err := requireSegments(id); err != nil {
		return ConsolePage[DiagnosticEvent]{}, err
	}
	if after != nil && (cursor != nil || *after == "") ||
		executionID != nil && !readUUID.MatchString(*executionID) ||
		generation != nil && *generation < 0 {
		return ConsolePage[DiagnosticEvent]{}, ErrConsoleQuery
	}
	return readConsolePage[DiagnosticEvent](ctx, c, after, call)
}

func (c *SandboxClient) Executions(ctx context.Context, id string, q ExecutionQuery) (ConsolePage[DiagnosticEvent], error) {
	return c.diagnosticPage(ctx, id, q.Cursor, q.After, q.ExecutionID, q.Generation, func(ctx context.Context, edit ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.ListAgentSandboxExecutions(ctx, id, &q, edit...)
	})
}

func (c *SandboxClient) Lifecycle(ctx context.Context, id string, q LifecycleQuery) (ConsolePage[DiagnosticEvent], error) {
	return c.diagnosticPage(ctx, id, q.Cursor, q.After, q.ExecutionID, q.Generation, func(ctx context.Context, edit ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.ListAgentSandboxLifecycle(ctx, id, &q, edit...)
	})
}

func (c *SandboxClient) Logs(ctx context.Context, id string, q LogQuery) (ConsolePage[DiagnosticEvent], error) {
	return c.diagnosticPage(ctx, id, q.Cursor, q.After, q.ExecutionID, q.Generation, func(ctx context.Context, edit ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.ListAgentSandboxLogs(ctx, id, &q, edit...)
	})
}

func (c *SandboxClient) Network(ctx context.Context, id string) (NetworkPolicy, error) {
	if err := requireSegments(id); err != nil {
		return NetworkPolicy{}, err
	}
	var v NetworkPolicy
	err := c.request(ctx, func(ctx context.Context, edit ...wire.RequestEditorFn) (*http.Response, error) {
		prefer := wire.IncludeOperations
		return c.wire.GetAgentSandboxNetwork(ctx, id, &wire.GetAgentSandboxNetworkParams{Prefer: &prefer}, edit...)
	}, &v)
	if err == nil && (v.AsOf.IsZero() || v.ControlledRead == "" || v.Preview == "" ||
		v.Facts != nil && (v.Facts.Inbound.Direction != "inbound" || v.Facts.Outbound.Direction != "outbound" || v.Facts.Unavailable == nil)) {
		return NetworkPolicy{}, ErrIntegrity
	}
	if err == nil && v.Facts != nil {
		for _, op := range v.Facts.Operations {
			if op.Operation == "" || op.Target == "" || op.Version < 1 || op.Source != "application-grant" || op.Status == "" || op.ExpiresAt.IsZero() {
				return NetworkPolicy{}, ErrIntegrity
			}
		}
	}
	return v, err
}

func (c *SandboxClient) Metrics(ctx context.Context, id string, q MetricsQuery) (ConsolePage[MetricSample], error) {
	if err := requireSegments(id); err != nil {
		return ConsolePage[MetricSample]{}, err
	}
	return readConsolePage[MetricSample](ctx, c, nil, func(ctx context.Context, edit ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.ListAgentSandboxMetrics(ctx, id, &q, edit...)
	})
}

// LatestMetrics never fetches individual sandboxes to fill omitted IDs.
func (c *SandboxClient) LatestMetrics(ctx context.Context, ids []string) (LatestSamples, error) {
	var v LatestSamples
	if len(ids) < 1 || len(ids) > 50 {
		return v, ErrConsoleQuery
	}
	wanted := make(map[string]bool, len(ids))
	for _, id := range ids {
		if !readUUID.MatchString(id) || wanted[id] {
			return v, ErrConsoleQuery
		}
		wanted[id] = true
	}
	err := c.request(ctx, func(ctx context.Context, edit ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.GetLatestSandboxMetrics(ctx, &wire.GetLatestSandboxMetricsParams{Ids: strings.Join(ids, ",")}, edit...)
	}, &v)
	if err != nil {
		return LatestSamples{}, err
	}
	if v.Items == nil || v.AsOf.IsZero() {
		return LatestSamples{}, ErrIntegrity
	}
	for _, sample := range v.Items {
		if !wanted[sample.SandboxID] || sample.Quality == "" {
			return LatestSamples{}, ErrIntegrity
		}
		delete(wanted, sample.SandboxID)
	}
	return v, ctx.Err()
}

func (c *SandboxClient) Concurrency(ctx context.Context) (ProjectConcurrency, error) {
	var v ProjectConcurrency
	err := c.request(ctx, c.wire.GetProjectConcurrency, &v)
	if err == nil && (v.AsOf.IsZero() || v.Project == "" || v.Items == nil || v.Limits == nil || v.Coverage != nil && (*v.Coverage < 0 || *v.Coverage > 1)) {
		return ProjectConcurrency{}, ErrIntegrity
	}
	return v, err
}

// CreateLabeled uses the inventory endpoint. Never retry an unknown outcome
// through CreateWithOptions: it would drop metadata from the request intent.
func (c *SandboxClient) CreateLabeled(ctx context.Context, options SandboxCreateOptions, labels map[string]string, key string) (SandboxReceipt, error) {
	if len(labels) == 0 || len(labels) > 16 || !readKey.MatchString(key) {
		return SandboxReceipt{}, ErrConsoleQuery
	}
	body := wire.AgentSandboxLabeledCreate{TemplateVersion: options.TemplateVersion, TTLSeconds: options.TTLSeconds, Metadata: &labels}
	if options.Reference != "" {
		body.Reference = &options.Reference
	}
	var receipt SandboxReceipt
	err := c.request(ctx, func(ctx context.Context, edit ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.CreateLabeledSandbox(ctx, &wire.CreateLabeledSandboxParams{IdempotencyKey: key}, body, edit...)
	}, &receipt)
	if err == nil && (receipt.SandboxID == "" || receipt.OperationID == "") {
		err = ErrIntegrity
	}
	if err != nil {
		return receipt, &SandboxCreateError{key, err}
	}
	return receipt, nil
}
