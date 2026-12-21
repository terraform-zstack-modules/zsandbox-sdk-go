package client

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	wire "github.com/terraform-zstack-modules/zsandbox-sdk-go/internal/generated"
)

// The opening execution ID identifies the interpreter for subsequent cells.
func (c *SandboxClient) OpenPythonSession(ctx context.Context, id, key string) (SandboxExecution, error) {
	return c.python(ctx, id, key, func(ctx context.Context, e ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.OpenAgentSandboxPythonSession(ctx, id, &wire.OpenAgentSandboxPythonSessionParams{IdempotencyKey: key}, e...)
	})
}

func (c *SandboxClient) EvaluatePythonSession(ctx context.Context, id, sid, key, source string) (SandboxExecution, error) {
	if requireSegments(sid) != nil || !utf8.ValidString(source) || len(source) < 1 || len(source) > 8192 || strings.ContainsRune(source, 0) {
		return SandboxExecution{}, errors.New("invalid Python session or source")
	}
	return c.python(ctx, id, key, func(ctx context.Context, e ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.EvaluateAgentSandboxPythonSession(ctx, id, sid, &wire.EvaluateAgentSandboxPythonSessionParams{IdempotencyKey: key}, wire.EvaluateAgentSandboxPythonSessionJSONRequestBody{Source: source}, e...)
	})
}

func (c *SandboxClient) ClosePythonSession(ctx context.Context, id, sid, key string) (SandboxExecution, error) {
	if err := requireSegments(sid); err != nil {
		return SandboxExecution{}, err
	}
	return c.python(ctx, id, key, func(ctx context.Context, e ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.CloseAgentSandboxPythonSession(ctx, id, sid, &wire.CloseAgentSandboxPythonSessionParams{IdempotencyKey: key}, e...)
	})
}

func (c *SandboxClient) python(ctx context.Context, id, key string, call jsonCall) (SandboxExecution, error) {
	if requireSegments(id) != nil || key == "" {
		return SandboxExecution{}, errors.New("missing sandbox or request key")
	}
	var x wire.AgentSandboxExecution
	if err := c.request(ctx, call, &x); err != nil {
		return execution(x), err
	}
	if x.ExecutionID == "" || x.State == "" {
		return execution(x), &SandboxError{Code: "OUTCOME_UNKNOWN", ExecutionID: x.ExecutionID}
	}
	if x.State == "Running" {
		return c.WaitExecution(ctx, id, x.ExecutionID)
	}
	return execution(x), nil
}

type TransferAction = wire.AgentSandboxTransferAction
type TransferBatch = wire.AgentSandboxTransferBatch
type TransferFile = wire.AgentSandboxTransferFile
type TransferChunk = wire.AgentSandboxTransferChunk

// FileTransfer uses the transfer ID as its idempotency key for every action.
// Begin, status and abort return a batch. Upload chunks and commits return
// file receipts. Download chunks return bytes and a digest.
func (c *SandboxClient) FileTransfer(ctx context.Context, id, direction, tid string, action TransferAction) (json.RawMessage, error) {
	if requireSegments(id, tid) != nil || (direction != "upload" && direction != "download") {
		return nil, errors.New("invalid file transfer")
	}
	var raw json.RawMessage
	err := c.request(ctx, func(ctx context.Context, e ...wire.RequestEditorFn) (*http.Response, error) {
		return c.wire.OperateAgentSandboxFileTransfer(ctx, id, wire.OperateAgentSandboxFileTransferParamsDirection(direction), tid, &wire.OperateAgentSandboxFileTransferParams{IdempotencyKey: tid}, action, e...)
	}, &raw)
	return raw, err
}

var ErrIntegrity = errors.New("sandbox content integrity check failed")

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func (c *SandboxClient) transferStatus(ctx context.Context, id, direction, tid string, index int) (TransferFile, int, error) {
	raw, err := c.FileTransfer(ctx, id, direction, tid, TransferAction{Action: "status"})
	if err != nil {
		return TransferFile{}, 0, err
	}
	var batch TransferBatch
	if json.Unmarshal(raw, &batch) != nil || batch.TransferID != tid || index < 0 || index >= len(batch.Files) || batch.Limits.ChunkBytes <= 0 || batch.Limits.ChunkBytes > 16<<20 {
		return TransferFile{}, 0, ErrIntegrity
	}
	f := batch.Files[index]
	if f.Error != nil {
		return f, 0, &SandboxError{Code: *f.Error}
	}
	if f.Length < 0 || f.Length > 16<<20 || f.ConfirmedOffset < 0 || f.ConfirmedOffset > f.Length {
		return f, 0, ErrIntegrity
	}
	return f, batch.Limits.ChunkBytes, nil
}

// ResumeUpload verifies the complete source before sending the unconfirmed suffix.
func (c *SandboxClient) ResumeUpload(ctx context.Context, id, tid string, index int, src io.ReadSeeker) (TransferFile, error) {
	f, size, err := c.transferStatus(ctx, id, "upload", tid, index)
	if err != nil {
		return f, err
	}
	if _, err = src.Seek(0, io.SeekStart); err != nil {
		return f, err
	}
	data, err := io.ReadAll(io.LimitReader(src, int64(f.Length)+1))
	if err != nil {
		return f, err
	}
	if len(data) != f.Length || digest(data) != f.Sha256 {
		return f, ErrIntegrity
	}
	for offset := f.ConfirmedOffset; offset < f.Length; {
		block := data[offset:min(offset+size, f.Length)]
		sum := digest(block)
		raw, err := c.FileTransfer(ctx, id, "upload", tid, TransferAction{Action: "chunk", File: &index, Offset: &offset, Content: &block, Sha256: &sum})
		if err != nil {
			return f, err
		}
		var receipt TransferFile
		if json.Unmarshal(raw, &receipt) != nil || receipt.ConfirmedOffset != offset+len(block) {
			return f, ErrIntegrity
		}
		offset = receipt.ConfirmedOffset
	}
	raw, err := c.FileTransfer(ctx, id, "upload", tid, TransferAction{Action: "commit", File: &index})
	if err != nil {
		return f, err
	}
	var receipt TransferFile
	if json.Unmarshal(raw, &receipt) != nil || receipt.Length != f.Length || receipt.Sha256 != f.Sha256 {
		return f, ErrIntegrity
	}
	return receipt, nil
}

// ResumeDownload preserves complete chunks and overwrites any partial chunk
// in private, seekable staging. Publish only after whole-file verification.
func (c *SandboxClient) ResumeDownload(ctx context.Context, id, tid string, index int, stage io.ReadWriteSeeker) error {
	f, size, err := c.transferStatus(ctx, id, "download", tid, index)
	if err != nil {
		return err
	}
	end, err := stage.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	if end < 0 || end > int64(f.Length) {
		return ErrIntegrity
	}
	offset := int(end)
	if offset < f.Length {
		offset -= offset % size
	}
	if _, err = stage.Seek(0, io.SeekStart); err != nil {
		return err
	}
	h := sha256.New()
	if _, err = io.CopyN(h, stage, int64(offset)); err != nil {
		return err
	}
	for offset < f.Length {
		raw, err := c.FileTransfer(ctx, id, "download", tid, TransferAction{Action: "chunk", File: &index, Offset: &offset})
		if err != nil {
			return err
		}
		var chunk TransferChunk
		want := min(size, f.Length-offset)
		if json.Unmarshal(raw, &chunk) != nil || chunk.Offset != offset || chunk.NextOffset != offset+want || len(chunk.Content) != want || digest(chunk.Content) != chunk.Sha256 {
			return ErrIntegrity
		}
		written, err := stage.Write(chunk.Content)
		if err != nil {
			return err
		}
		if written != want {
			return io.ErrShortWrite
		}
		h.Write(chunk.Content)
		offset += want
	}
	if fmt.Sprintf("%x", h.Sum(nil)) != f.Sha256 {
		return ErrIntegrity
	}
	return nil
}
