package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/terraform-zstack-modules/zsandbox-sdk-go/internal/contractpolicy"
)

const baseline = `{"openapi":"3.1.0","paths":{"/sandboxes":{"post":{}}},"components":{"schemas":{"Create":{"type":"object","required":["ttl"],"properties":{"ttl":{"type":"integer","maximum":3600}}}}}}`

func TestGate(t *testing.T) {
	digest := strings.TrimPrefix(contractpolicy.SHA256Digest([]byte(baseline)), "sha256:")
	verify := func(base, candidate, evidence, trust string) error {
		return verifyPinned(base, candidate, digest, evidence, trust)
	}
	breaking := strings.Replace(baseline, "3600", "1800", 1)
	additive := strings.Replace(baseline, `"ttl":{"type"`, `"label":{"type":"string"},"ttl":{"type"`, 1)
	introduced := strings.Replace(baseline, `"maximum":3600`, `"maximum":3600,"minimum":20`, 1)
	removed := strings.Replace(baseline, `"required":["ttl"],"properties":{"ttl":{"type":"integer","maximum":3600}}`, `"properties":{}`, 1)
	root := t.TempDir()
	baseFile := write(t, root, "baseline.json", []byte(baseline))

	for _, c := range []struct{ name, candidate, want string }{
		{"unchanged", baseline, ""},
		{"additive", additive, ""},
		{"narrower TTL", breaking, "requires signed approval"},
		{"new request constraint", introduced, "requires signed approval"},
		{"removed required property", removed, "requires signed approval"},
		{"invalid document", "{}", "invalid baseline or candidate"},
	} {
		t.Run(c.name, func(t *testing.T) {
			input := write(t, t.TempDir(), "candidate.json", []byte(c.candidate))
			expect(t, verify(baseFile, input, "", ""), c.want)
		})
	}
	t.Run("missing baseline", func(t *testing.T) {
		expect(t, verify(filepath.Join(root, "missing.json"), baseFile, "", ""), "read baseline")
	})
	t.Run("signed approval", func(t *testing.T) {
		candidatePath := write(t, root, "breaking.json", []byte(breaking))
		evidence := t.TempDir()
		trustKey := signedApproval(t, root, evidence, baseline, breaking, time.Now().Add(time.Hour))
		expect(t, verify(baseFile, candidatePath, evidence, trustKey), "")

		mismatch := strings.Replace(baseline, "3600", "900", 1)
		mismatchPath := write(t, root, "other-breaking.json", []byte(mismatch))
		expect(t, verify(baseFile, mismatchPath, evidence, trustKey), "not bound to the baseline and candidate")

		otherTrust := signedApproval(t, t.TempDir(), t.TempDir(), baseline, breaking, time.Now().Add(time.Hour))
		expect(t, verify(baseFile, candidatePath, evidence, otherTrust), "verify breaking evidence signature")

		write(t, evidence, "migration.md", []byte("changed since approval"))
		expect(t, verify(baseFile, candidatePath, evidence, trustKey), "migration guide digest mismatch")
		expired := t.TempDir()
		expiredTrust := signedApproval(t, t.TempDir(), expired, baseline, breaking, time.Now().Add(-time.Minute))
		expect(t, verify(baseFile, candidatePath, expired, expiredTrust), "approval is incomplete")
	})
	t.Run("trusted baseline anchor", func(t *testing.T) {
		digest := strings.TrimPrefix(contractpolicy.SHA256Digest([]byte(baseline)), "sha256:")
		candidate := write(t, t.TempDir(), "candidate.json", []byte(additive))
		expect(t, verifyPinned(baseFile, candidate, digest, "", ""), "")
		expect(t, verifyPinned(baseFile, baseFile, digest, "", ""), "own baseline")
		expect(t, verifyPinned(candidate, baseFile, digest, "", ""), "digest mismatch")
		expect(t, verifyPinned(baseFile, candidate, "", "", ""), "trusted baseline")
	})
}

func write(t *testing.T, directory, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func encode(t *testing.T, value any) []byte {
	t.Helper()
	bytes, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return bytes
}

func expect(t *testing.T, err error, want string) {
	t.Helper()
	if want == "" {
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("expected %q, got %v", want, err)
	}
}

func signedApproval(t *testing.T, root, evidence, old, new string, expires time.Time) string {
	t.Helper()
	baseDigest, candidateDigest := contractpolicy.SHA256Digest([]byte(old)), contractpolicy.SHA256Digest([]byte(new))
	diff := encode(t, map[string]any{
		"schemaVersion": "zsvirt.openapi-diff/v1", "baselineDigest": baseDigest,
		"candidateDigest": candidateDigest, "classification": "breaking", "changes": []string{"ttl max 3600 to 1800"},
	})
	decision := encode(t, map[string]any{
		"schemaVersion": "zsvirt.openapi-breaking-approval/v2", "baselineDigest": baseDigest,
		"candidateDigest": candidateDigest, "approved": true, "approvedBy": "synthetic-reviewer",
		"approvedAt": time.Now().Add(-time.Hour).UTC(), "expiresAt": expires.UTC(), "decision": "Approve the synthetic TTL change",
	})
	manifest := map[string]any{
		"schemaVersion": "zsvirt.openapi-breaking-evidence/v1", "baselineDigest": baseDigest, "candidateDigest": candidateDigest,
	}
	for _, doc := range []struct {
		field, name string
		data        []byte
	}{
		{"machineReadableDiff", "diff.json", diff},
		{"migrationGuide", "migration.md", []byte("Switch to the new TTL limit.")},
		{"approval", "approval.json", decision},
		{"releaseNotes", "release.md", []byte("TTL maximum now 1800.")},
	} {
		write(t, evidence, doc.name, doc.data)
		manifest[doc.field] = map[string]string{"file": doc.name, "digest": contractpolicy.SHA256Digest(doc.data)}
	}
	manifestBytes := encode(t, manifest)
	write(t, evidence, "manifest.json", manifestBytes)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	hash := crypto.SHA256.New()
	hash.Write(manifestBytes)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash.Sum(nil))
	if err != nil {
		t.Fatal(err)
	}
	write(t, evidence, "manifest.sig", sig)
	pub := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&key.PublicKey)})
	return write(t, root, "public.pem", pub)
}
