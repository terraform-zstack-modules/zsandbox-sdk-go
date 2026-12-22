package client

import (
	"context"
	"errors"
	wire "github.com/terraform-zstack-modules/zsandbox-sdk-go/internal/generated"
	"net/http"
)

type WorkspaceIntent = wire.WorkspaceIntent
type WorkspaceMode = wire.WorkspaceIntentMode

const (
	WorkspaceDisk   = wire.WorkspaceIntentModeDisk
	WorkspaceMemory = wire.WorkspaceIntentModeMemory
)

type WorkspaceView = wire.WorkspaceView
type WorkspaceOperation = wire.WorkspaceOperation
type WorkspaceUnknown struct{ Key string }

func (*WorkspaceUnknown) Error() string {
	return "workspace outcome unconfirmed; query the original key"
}

func (c *SandboxClient) workspaceOp(ctx context.Context, key string, body *WorkspaceIntent) (WorkspaceOperation, error) {
	var out WorkspaceOperation
	if !readKey.MatchString(key) {
		return out, errors.New("invalid workspace key")
	}
	err := c.request(ctx, func(ctx context.Context, e ...wire.RequestEditorFn) (*http.Response, error) {
		if body == nil {
			return c.wire.GetWorkspaceOperation(ctx, key, e...)
		}
		return c.wire.SubmitWorkspace(ctx, &wire.SubmitWorkspaceParams{IdempotencyKey: key}, *body, e...)
	}, &out)
	if err == nil && out.Key == key && readUUID.MatchString(out.WorkspaceID) && out.Intent.Action != "" && (body == nil || body.Action == out.Intent.Action) {
		switch out.State {
		case "Applied", "Pending", "Conflict", "Expired", "NoCapacity", "DiskRequired":
			return out, nil
		}
	}
	var api *SandboxError
	if errors.As(err, &api) && api.Status >= 400 && api.Status < 500 && api.Status != 408 {
		return WorkspaceOperation{}, api
	}
	return WorkspaceOperation{}, &WorkspaceUnknown{key}
}

// SubmitWorkspace submits once. Only Applied confirms the requested action.
func (c *SandboxClient) SubmitWorkspace(ctx context.Context, key string, a WorkspaceIntent) (WorkspaceOperation, error) {
	if a.DisplayName != nil && a.Action != "create" {
		return WorkspaceOperation{}, ErrConsoleQuery
	}
	return c.workspaceOp(ctx, key, &a)
}
func (c *SandboxClient) WorkspaceOperation(ctx context.Context, key string) (WorkspaceOperation, error) {
	return c.workspaceOp(ctx, key, nil)
}
func (c *SandboxClient) Workspace(ctx context.Context, id string) (WorkspaceView, error) {
	var v WorkspaceView
	if !readUUID.MatchString(id) {
		return v, errors.New("invalid workspace id")
	}
	err := c.request(ctx, func(ctx context.Context, e ...wire.RequestEditorFn) (*http.Response, error) {
		facts := wire.GetWorkspaceParamsXConsoleFactsV1
		return c.wire.GetWorkspace(ctx, id, &wire.GetWorkspaceParams{XConsoleFacts: &facts}, e...)
	}, &v)
	if err == nil && (id != v.WorkspaceID || v.Phase == "" || v.Versions == nil) {
		return WorkspaceView{}, errors.New("unconfirmed workspace")
	}
	return v, err
}
