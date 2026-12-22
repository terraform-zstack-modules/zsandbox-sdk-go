package client

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"time"

	wire "github.com/terraform-zstack-modules/zsandbox-sdk-go/internal/generated"
)

// Discovery reads exactly one page and never refreshes a lease. Keep the
// original filters when passing NextCursor. Truncated means a scan bound
// was reached even if the current page has no continuation.
type Discovery[T any] struct {
	Change          string           `json:"change,omitempty"`
	Editor          *DirectoryEditor `json:"editor,omitempty"`
	AsOf            time.Time        `json:"asOf"`
	Items           []T              `json:"items"`
	HasMore         bool             `json:"hasMore"`
	NextCursor      string           `json:"nextCursor,omitempty"`
	Version         string           `json:"version,omitempty"`
	Truncated       *bool            `json:"truncated,omitempty"`
	EvidenceMissing *bool            `json:"evidenceMissing,omitempty"`
	Redacted        *bool            `json:"redacted,omitempty"`
}

type DirectoryEditor struct {
	Protocol                     int    `json:"protocol"`
	SandboxID                    string `json:"sandboxId"`
	Generation                   int64  `json:"generation"`
	CreateOnly                   bool   `json:"createOnly"`
	WorkingDirectory             bool   `json:"workingDirectory"`
	RequiresWorkspaceForTerminal bool   `json:"requiresWorkspaceForTerminal"`
}

type DirectoryQuery = wire.ListAgentSandboxDirectoryParams
type ArtifactsQuery = wire.ListAgentSandboxArtifactsParams
type ArtifactRecipientsQuery = wire.ListArtifactRecipientsParams
type ArtifactInboxQuery = wire.ListArtifactInboxParams
type WorkspacesQuery = wire.ListWorkspacesParams
type TemplatesQuery = wire.ListTemplatesParams
type TemplateBuildsQuery = wire.ListTemplateBuildsParams
type TemplateBuildLogsQuery = wire.ListTemplateBuildLogsParams
type TemplateTagsQuery = wire.ListTemplateTagsParams

type DirectoryEntry struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Length *int64 `json:"length"`
}
type VisibleArtifact struct {
	Artifact
	Permission string `json:"permission"`
}

// The generated artifact maps omitted integer fields to zero. A real
// zero-length artifact must remain distinguishable from an incomplete row.
func (a *VisibleArtifact) UnmarshalJSON(data []byte) error {
	type row VisibleArtifact
	var v struct {
		row
		Length          *int `json:"length"`
		CleanupAttempts *int `json:"cleanupAttempts"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	if v.Length == nil || v.CleanupAttempts == nil || *v.CleanupAttempts < 0 {
		return ErrIntegrity
	}
	*a = VisibleArtifact(v.row)
	a.Length = *v.Length
	a.CleanupAttempts = *v.CleanupAttempts
	return nil
}

type ArtifactRecipient struct {
	ApplicationID string    `json:"applicationId"`
	ExpiresAt     time.Time `json:"expiresAt"`
}
type WorkspaceSummary struct {
	CostSource            *wire.WorkspaceViewCostSource     `json:"costSource,omitempty"`
	IdleMode              *wire.WorkspaceViewIdleMode       `json:"idleMode,omitempty"`
	LifecycleKind         *wire.WorkspaceViewLifecycleKind  `json:"lifecycleKind,omitempty"`
	MemoryReason          *wire.WorkspaceViewMemoryReason   `json:"memoryReason,omitempty"`
	PauseReason           *wire.WorkspaceViewPauseReason    `json:"pauseReason,omitempty"`
	RecoveryBytes         *int64                            `json:"recoveryBytes,omitempty"`
	RecoveryExpiresAt     *time.Time                        `json:"recoveryExpiresAt,omitempty"`
	RecoveryMemoryUntilMs *int64                            `json:"recoveryMemoryUntilMs,omitempty"`
	RecoveryReason        *wire.WorkspaceViewRecoveryReason `json:"recoveryReason,omitempty"`
	RecoveryVersionID     *string                           `json:"recoveryVersionId,omitempty"`
	ServerTime            *time.Time                        `json:"serverTime,omitempty"`
	InstanceExpiresAt     *time.Time                        `json:"instanceExpiresAt,omitempty"`
	LeaseExpiresAt        *time.Time                        `json:"leaseExpiresAt,omitempty"`
	RenewalLimitAt        *time.Time                        `json:"renewalLimitAt,omitempty"`
	Renewable             *bool                             `json:"renewable,omitempty"`
	RenewalReason         *string                           `json:"renewalReason,omitempty"`
	SourceVersionID       *string                           `json:"sourceVersionId,omitempty"`
	LastSandboxID         *string                           `json:"lastSandboxId,omitempty"`
	LastLease             *int64                            `json:"lastLease,omitempty"`
	WorkspaceID           string                            `json:"workspaceId"`
	TemplateVersion       string                            `json:"templateVersion"`
	DisplayName           string                            `json:"displayName,omitempty"`
	Phase                 string                            `json:"phase"`
	Lease                 *int64                            `json:"lease"`
	SandboxID             string                            `json:"sandboxId,omitempty"`
	DeadlineVersion       *int64                            `json:"deadlineVersion,omitempty"`
	DeadlineMS            *int64                            `json:"deadlineMs,omitempty"`
	ActivityAt            *time.Time                        `json:"activityAt,omitempty"`
	VersionCount          *int64                            `json:"versionCount"`
	LastCapturedAt        *time.Time                        `json:"lastCapturedAt,omitempty"`
}
type TemplateVersion struct {
	Version        string     `json:"version"`
	State          string     `json:"state"`
	ArtifactDigest string     `json:"artifactDigest"`
	BuildID        string     `json:"buildId,omitempty"`
	Available      *bool      `json:"available"`
	Protocol       int64      `json:"protocol"`
	VCPUs          int64      `json:"vcpus"`
	MemoryMiB      int64      `json:"memoryMiB"`
	DiskBytes      int64      `json:"diskBytes"`
	Capabilities   []string   `json:"capabilities,omitempty"`
	PublishedAt    *time.Time `json:"publishedAt,omitempty"`
	Tags           []string   `json:"tags,omitempty"`
}
type TemplateBuild struct {
	BuildID          string     `json:"buildId"`
	Version          string     `json:"version,omitempty"`
	State            string     `json:"state"`
	Source           string     `json:"source,omitempty"`
	Commit           string     `json:"commit,omitempty"`
	DefinitionSHA256 string     `json:"definitionSha256,omitempty"`
	Reason           string     `json:"reason,omitempty"`
	ArtifactDigest   string     `json:"artifactDigest,omitempty"`
	CanApprove       *bool      `json:"canApprove,omitempty"`
	EvidenceAt       *time.Time `json:"evidenceAt,omitempty"`
	CreatedAt        time.Time  `json:"createdAt"`
}
type TemplateBuildLog struct {
	Stage  string    `json:"stage"`
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
}
type TemplateTag struct {
	Previous string    `json:"previous,omitempty"`
	Tag      string    `json:"tag"`
	Version  string    `json:"version"`
	Revision int64     `json:"revision"`
	Reason   string    `json:"reason"`
	At       time.Time `json:"at"`
}

func validBuildState(s string) bool {
	switch s {
	case "Queued", "Building", "Unconfirmed", "Failed", "Succeeded", "Approved", "Published", "Withdrawn":
		return true
	}
	return false
}

var directorySegment = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)

func (d DirectoryEntry) valid() bool {
	return directorySegment.MatchString(d.Name) && (d.Kind == "file" || d.Kind == "directory") && d.Length != nil && *d.Length >= 0
}
func (a VisibleArtifact) valid() bool {
	return a.ArtifactID != "" && a.SandboxID != "" && a.ExecutionID != "" && a.GuestGeneration > 0 && a.ContentType != "" && a.State == "Ready" && a.Length >= 0 && digest64.MatchString(a.Sha256) && !a.ExpiresAt.IsZero() && a.DeletedAt == nil && (a.Permission == "owner" || a.Permission == "content" || a.Permission == "metadata")
}
func (a ArtifactRecipient) valid() bool { return a.ApplicationID != "" && !a.ExpiresAt.IsZero() }
func (w WorkspaceSummary) valid() bool {
	switch w.Phase {
	case "Idle", "Binding", "Active", "Freezing", "Frozen", "Stopped", "Closing":
		return w.WorkspaceID != "" && w.TemplateVersion != "" && w.Lease != nil && *w.Lease >= 0 && w.VersionCount != nil && *w.VersionCount >= 0
	}
	return false
}
func (t TemplateVersion) valid() bool {
	return t.Version != "" && validBuildState(t.State) && t.Available != nil && (!*t.Available || t.State == "Published") && t.Protocol > 0 && t.VCPUs > 0 && t.MemoryMiB > 0 && t.DiskBytes > 0 && digest64.MatchString(strings.TrimPrefix(t.ArtifactDigest, "sha256:"))
}
func (b TemplateBuild) valid() bool {
	return b.BuildID != "" && validBuildState(b.State) && !b.CreatedAt.IsZero()
}
func (l TemplateBuildLog) valid() bool { return l.Stage != "" && l.Reason != "" && !l.At.IsZero() }
func (t TemplateTag) valid() bool {
	return (t.Version != "" || (t.Reason == "remove" && t.Previous != "")) && t.Tag != "" && t.Revision > 0 && t.Reason != "" && !t.At.IsZero()
}

func discover[T interface{ valid() bool }](ctx context.Context, c *SandboxClient, limit *int, call jsonCall) (Discovery[T], error) {
	var zero Discovery[T]
	if limit != nil && (*limit < 1 || *limit > 100) {
		return zero, ErrConsoleQuery
	}
	var p struct {
		Discovery[T]
		More *bool `json:"hasMore"`
	}
	if err := c.request(ctx, call, &p); err != nil {
		return zero, err
	}
	if p.More == nil || p.AsOf.IsZero() || p.Items == nil || len(p.Items) > 100 || (limit != nil && len(p.Items) > *limit) || *p.More != (p.NextCursor != "") {
		return zero, ErrIntegrity
	}
	p.HasMore = *p.More
	for _, row := range p.Items {
		if !row.valid() {
			return zero, ErrIntegrity
		}
	}
	return p.Discovery, ctx.Err()
}
func (c *SandboxClient) Directory(ctx context.Context, id string, q DirectoryQuery) (Discovery[DirectoryEntry], error) {
	if err := requireSegments(id); err != nil {
		return Discovery[DirectoryEntry]{}, err
	}
	checking := q.CheckVersion != nil || q.Generation != nil
	if checking && (q.CheckVersion == nil || !digest64.MatchString(*q.CheckVersion) || q.Generation == nil || *q.Generation < 1 || q.Limit != nil || q.Cursor != nil) {
		return Discovery[DirectoryEntry]{}, ErrConsoleQuery
	}
	p, err := discover[DirectoryEntry](ctx, c, q.Limit, func(ctx context.Context, e ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.ListAgentSandboxDirectory(ctx, id, &q, e...)
	})
	if err == nil && (p.Truncated == nil || p.Version == "") {
		return Discovery[DirectoryEntry]{}, ErrIntegrity
	}
	if err == nil && checking && (p.HasMore || len(p.Items) != 0 || (p.Change != "unknown" &&
		(*p.Truncated || !digest64.MatchString(p.Version) || (p.Change != "unchanged" && p.Change != "changed") ||
			(p.Change == "unchanged") != (*q.CheckVersion == p.Version)))) {
		return Discovery[DirectoryEntry]{}, ErrIntegrity
	}
	return p, err
}

func (c *SandboxClient) Artifacts(ctx context.Context, id string, q ArtifactsQuery) (Discovery[VisibleArtifact], error) {
	if err := requireSegments(id); err != nil {
		return Discovery[VisibleArtifact]{}, err
	}
	return discover[VisibleArtifact](ctx, c, q.Limit, func(ctx context.Context, e ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.ListAgentSandboxArtifacts(ctx, id, &q, e...)
	})
}

func (c *SandboxClient) ArtifactRecipients(ctx context.Context, id string, q ArtifactRecipientsQuery) (Discovery[ArtifactRecipient], error) {
	if err := requireSegments(id); err != nil {
		return Discovery[ArtifactRecipient]{}, err
	}
	return discover[ArtifactRecipient](ctx, c, q.Limit, func(ctx context.Context, e ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.ListArtifactRecipients(ctx, id, &q, e...)
	})
}

func (c *SandboxClient) ArtifactInbox(ctx context.Context, q ArtifactInboxQuery) (Discovery[VisibleArtifact], error) {
	return discover[VisibleArtifact](ctx, c, q.Limit, func(ctx context.Context, e ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.ListArtifactInbox(ctx, &q, e...)
	})
}

func (c *SandboxClient) Workspaces(ctx context.Context, q WorkspacesQuery) (Discovery[WorkspaceSummary], error) {
	return discover[WorkspaceSummary](ctx, c, q.Limit, func(ctx context.Context, e ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.ListWorkspaces(ctx, &q, e...)
	})
}

func (c *SandboxClient) Templates(ctx context.Context, q TemplatesQuery) (Discovery[TemplateVersion], error) {
	return discover[TemplateVersion](ctx, c, q.Limit, func(ctx context.Context, e ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.ListTemplates(ctx, &q, e...)
	})
}

func (c *SandboxClient) TemplateBuilds(ctx context.Context, q TemplateBuildsQuery) (Discovery[TemplateBuild], error) {
	return discover[TemplateBuild](ctx, c, q.Limit, func(ctx context.Context, e ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.ListTemplateBuilds(ctx, &q, e...)
	})
}

func (c *SandboxClient) TemplateBuildLogs(ctx context.Context, id string, q TemplateBuildLogsQuery) (Discovery[TemplateBuildLog], error) {
	if err := requireSegments(id); err != nil {
		return Discovery[TemplateBuildLog]{}, err
	}
	p, err := discover[TemplateBuildLog](ctx, c, q.Limit, func(ctx context.Context, e ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.ListTemplateBuildLogs(ctx, id, &q, e...)
	})
	if err == nil && (p.EvidenceMissing == nil || p.Redacted == nil) {
		return Discovery[TemplateBuildLog]{}, ErrIntegrity
	}
	return p, err
}

func (c *SandboxClient) TemplateTags(ctx context.Context, version string, q TemplateTagsQuery) (Discovery[TemplateTag], error) {
	if err := requireSegments(version); err != nil {
		return Discovery[TemplateTag]{}, err
	}
	return discover[TemplateTag](ctx, c, q.Limit, func(ctx context.Context, e ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.ListTemplateTags(ctx, version, &q, e...)
	})
}

func (c *SandboxClient) Template(ctx context.Context, version string) (TemplateVersion, error) {
	var v TemplateVersion
	if err := requireSegments(version); err != nil {
		return v, err
	}
	err := c.request(ctx, func(ctx context.Context, e ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.GetTemplate(ctx, version, e...)
	}, &v)
	if err != nil {
		return TemplateVersion{}, err
	}
	if !v.valid() || v.Version != version {
		return TemplateVersion{}, ErrIntegrity
	}
	return v, ctx.Err()
}
