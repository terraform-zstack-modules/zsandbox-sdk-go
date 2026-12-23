package client

import (
	"context"
	"errors"
	"net"
)

// Recovery returns guidance, never replaying the request. Pass true for any
// operation that may write. Reconcile using the original key and parameters.
func Recovery(err error, write bool) string {
	var api *SandboxError
	var network net.Error
	var pending *ReadUnknown
	if errors.As(err, &pending) {
		return "check_original"
	}
	var workspace *WorkspaceUnknown
	if errors.As(err, &workspace) || errors.Is(err, errReadStatusUnavailable) {
		if !write {
			return "retry_read"
		}
		return "check_original"
	}
	uncertain := errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || errors.As(err, &network)
	if errors.As(err, &api) {
		switch {
		case api.Status == 403 || api.Status == 401 || api.Status == 501:
			return "stop"
		case api.Status == 404 && api.Code == CodePreviewNotCreated:
			return "not_created"
		case api.Status == 409 && api.Code == CodePreviewUnconfirmed:
			return "check_original"
		}
		uncertain = api.Code == "OUTCOME_UNKNOWN" || api.Code == "INVALID_REPLY" || api.Status == 408 || api.Status == 429 || api.Status >= 500
	}
	if uncertain {
		if write {
			return "check_original"
		}
		return "retry_read"
	}
	return "stop"
}
