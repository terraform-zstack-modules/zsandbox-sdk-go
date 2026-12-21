package client

import (
	"context"
	"errors"
	"io"
	"net/http"

	wire "github.com/terraform-zstack-modules/zsandbox-sdk-go/internal/generated"
)

type Artifact = wire.AgentSandboxArtifact
type ArtifactInput = wire.PublishAgentSandboxArtifactJSONRequestBody
type ArtifactAccess = wire.ChangeAgentSandboxArtifactAccessJSONRequestBody
type ArtifactPermission = wire.ChangeAgentSandboxArtifactAccessJSONBodyPermission

func (c *SandboxClient) PublishArtifact(ctx context.Context, id, key string, input ArtifactInput) (Artifact, error) {
	var a Artifact
	if requireSegments(id) != nil || key == "" {
		return a, errors.New("invalid sandbox or request key")
	}
	err := c.request(ctx, func(ctx context.Context, e ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.PublishAgentSandboxArtifact(ctx, id, &wire.PublishAgentSandboxArtifactParams{IdempotencyKey: key}, input, e...)
	}, &a)
	if err == nil && (a.ArtifactID == "" || a.SandboxID != id || a.Sha256 != input.Sha256 || a.Length != input.Length) {
		return a, ErrIntegrity
	}
	return a, err
}

func (c *SandboxClient) GetArtifact(ctx context.Context, id, aid string) (Artifact, error) {
	var a Artifact
	if err := requireSegments(id, aid); err != nil {
		return a, err
	}
	err := c.request(ctx, func(ctx context.Context, e ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.GetAgentSandboxArtifact(ctx, id, aid, e...)
	}, &a)
	if err == nil && (a.ArtifactID != aid || a.SandboxID != id) {
		return a, ErrIntegrity
	}
	return a, err
}

func (c *SandboxClient) ChangeArtifactAccess(ctx context.Context, id, aid string, input ArtifactAccess) error {
	if err := requireSegments(id, aid); err != nil {
		return err
	}
	return c.request(ctx, func(ctx context.Context, e ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.ChangeAgentSandboxArtifactAccess(ctx, id, aid, input, e...)
	}, nil)
}

// DownloadArtifact returns no bytes on a short read or checksum mismatch.
func (c *SandboxClient) DownloadArtifact(ctx context.Context, id, aid string) ([]byte, error) {
	if err := requireSegments(id, aid); err != nil {
		return nil, err
	}
	res, err := c.wire.DownloadAgentSandboxArtifact(ctx, id, aid, c.edit("application/octet-stream", false))
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, (16<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > 16<<20 || digest(data) != res.Header.Get("X-Content-SHA256") {
		return nil, ErrIntegrity
	}
	return data, nil
}
