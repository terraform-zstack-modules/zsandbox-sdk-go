package client

import (
	"context"
	"testing"
)

func TestRecoveryAdvice(t *testing.T) {
	for _, v := range []struct {
		err   error
		write bool
		want  string
	}{
		{&SandboxError{Status: 404, Code: "NOT_FOUND"}, false, "stop"},
		{&SandboxError{Status: 404, Code: CodePreviewNotCreated}, true, "not_created"},
		{&SandboxError{Status: 409, Code: CodePreviewUnconfirmed}, false, "check_original"},
		{&WorkspaceUnknown{"original"}, false, "retry_read"},
		{&WorkspaceUnknown{"original"}, true, "check_original"},
		{&SandboxError{Status: 403}, true, "stop"}, {&SandboxError{Status: 429}, false, "retry_read"},
		{&SandboxError{Status: 503}, true, "check_original"}, {context.DeadlineExceeded, false, "retry_read"},
	} {
		if got := Recovery(v.err, v.write); got != v.want {
			t.Fatalf("%v: %q", v.err, got)
		}
	}
}
