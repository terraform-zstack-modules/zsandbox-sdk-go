package client

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"time"

	wire "github.com/terraform-zstack-modules/zsandbox-sdk-go/internal/generated"
)

type ReadResult = wire.SandboxReadResult
type ReadUnknown struct{ RequestKey string }

func (*ReadUnknown) Error() string {
	return "registered read outcome unknown; query the original request key"
}

var errReadStatusUnavailable = errors.New("registered read status unavailable")
var readOperation = regexp.MustCompile("^[a-z][a-z0-9-]{0,47}$")
var readKey = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
var readUUID = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

func validRead(r ReadResult) bool {
	if !readUUID.MatchString(r.RequestID) {
		return false
	}
	switch r.State {
	case "Succeeded":
		return r.Amount != nil && *r.Amount >= 0 && *r.Amount <= 2147483647
	case "Unknown", "Failed", "Revoked", "Cancelled":
		return r.Amount == nil
	}
	return false
}

func (c *SandboxClient) registeredRead(ctx context.Context, key string, submit bool, fn jsonCall) (ReadResult, error) {
	var result ReadResult
	err := c.request(ctx, fn, &result)
	if err == nil && validRead(result) {
		return result, nil
	}
	var api *SandboxError
	if errors.As(err, &api) && api.Status >= 400 && api.Status < 500 && api.Status != 408 {
		code := "REJECTED"
		switch api.Status {
		case 403:
			code = "ACCESS_DENIED"
		case 409:
			code = "CONFLICT"
		case 401:
			code = "UNAUTHENTICATED"
		case 404:
			code = "NOT_FOUND"
		}
		return ReadResult{}, &SandboxError{Status: api.Status, Code: code}
	}
	if submit {
		return ReadResult{}, &ReadUnknown{key}
	}
	if ctx.Err() != nil {
		return ReadResult{}, ctx.Err()
	}
	return ReadResult{}, errReadStatusUnavailable
}

// SubmitRead sends a single request. After a transport failure use ReadStatus.
func (c *SandboxClient) SubmitRead(ctx context.Context, id, key, operation, date string) (ReadResult, error) {
	day, err := time.Parse(time.DateOnly, date)
	if err != nil || day.Year() < 2000 || day.Year() > 2099 || !readOperation.MatchString(operation) || !readKey.MatchString(key) || !readUUID.MatchString(id) {
		return ReadResult{}, errors.New("invalid registered read")
	}
	return c.registeredRead(ctx, key, true, func(ctx context.Context, e ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.SubmitAgentSandboxRead(ctx, id, &wire.SubmitAgentSandboxReadParams{IdempotencyKey: key}, wire.SandboxReadInput{Operation: operation, Date: date}, e...)
	})
}

func (c *SandboxClient) ReadStatus(ctx context.Context, id, key string) (ReadResult, error) {
	if !readKey.MatchString(key) || !readUUID.MatchString(id) {
		return ReadResult{}, errors.New("invalid registered read identity")
	}
	return c.registeredRead(ctx, key, false, func(ctx context.Context, e ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.GetAgentSandboxRead(ctx, id, key, e...)
	})
}
