// Sandbox tenant compatibility policy from the verified v0.1.1-sb141.1 baseline.
package contractpolicy

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type evidenceFile struct {
	File   string `json:"file"`
	Digest string `json:"digest"`
}

type openAPIBreakingEvidence struct {
	SchemaVersion       string       `json:"schemaVersion"`
	BaselineDigest      string       `json:"baselineDigest"`
	CandidateDigest     string       `json:"candidateDigest"`
	MachineReadableDiff evidenceFile `json:"machineReadableDiff"`
	MigrationGuide      evidenceFile `json:"migrationGuide"`
	Approval            evidenceFile `json:"approval"`
	ReleaseNotes        evidenceFile `json:"releaseNotes"`
}

type AlphaContractChange struct {
	Breaking                    bool
	MachineReadableContractDiff bool
	MigrationGuide              bool
	ExplicitApproval            bool
	ReleaseNotes                bool
}

func (change AlphaContractChange) Validate() error {
	if !change.Breaking {
		return nil
	}
	if !change.MachineReadableContractDiff || !change.MigrationGuide || !change.ExplicitApproval || !change.ReleaseNotes {
		return errors.New("v1alpha1 breaking changes require a machine diff, migration guide, explicit approval, and release notes")
	}
	return nil
}

func SHA256Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func VerifyDetachedSHA256(document, signature, trustRootPEM []byte) error {
	block, _ := pem.Decode(trustRootPEM)
	if block == nil {
		return errors.New("evidence trust root is not PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		if key, parseErr := x509.ParsePKCS1PublicKey(block.Bytes); parseErr == nil {
			parsed = key
		} else {
			return err
		}
	}
	key, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return errors.New("evidence trust root must contain an RSA public key")
	}
	digest := sha256.Sum256(document)
	return rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature)
}

func ValidateOpenAPIBreakingEvidence(manifestPath, signaturePath, trustRootPath string, baseline, candidate []byte) error {
	manifest, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("read breaking evidence manifest: %w", err)
	}
	signature, err := os.ReadFile(signaturePath)
	if err != nil {
		return fmt.Errorf("read breaking evidence signature: %w", err)
	}
	trustRoot, err := os.ReadFile(trustRootPath)
	if err != nil {
		return fmt.Errorf("read breaking evidence trust root: %w", err)
	}
	if err = VerifyDetachedSHA256(manifest, signature, trustRoot); err != nil {
		return fmt.Errorf("verify breaking evidence signature: %w", err)
	}
	var evidence openAPIBreakingEvidence
	decoder := json.NewDecoder(bytes.NewReader(manifest))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&evidence); err != nil {
		return fmt.Errorf("decode breaking evidence manifest: %w", err)
	}
	if err = decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("breaking evidence manifest has trailing JSON")
	}
	baselineDigest, candidateDigest := SHA256Digest(baseline), SHA256Digest(candidate)
	if evidence.SchemaVersion != "zsvirt.openapi-breaking-evidence/v1" || evidence.BaselineDigest != baselineDigest || evidence.CandidateDigest != candidateDigest {
		return errors.New("breaking evidence is not bound to the baseline and candidate")
	}
	base := filepath.Dir(manifestPath)
	diff, err := readBoundEvidenceFile(base, evidence.MachineReadableDiff, "machine-readable diff")
	if err != nil {
		return err
	}
	guide, err := readBoundEvidenceFile(base, evidence.MigrationGuide, "migration guide")
	if err != nil {
		return err
	}
	approval, err := readBoundEvidenceFile(base, evidence.Approval, "approval")
	if err != nil {
		return err
	}
	notes, err := readBoundEvidenceFile(base, evidence.ReleaseNotes, "release notes")
	if err != nil {
		return err
	}
	var machineDiff struct {
		SchemaVersion   string   `json:"schemaVersion"`
		BaselineDigest  string   `json:"baselineDigest"`
		CandidateDigest string   `json:"candidateDigest"`
		Classification  string   `json:"classification"`
		Changes         []string `json:"changes"`
	}
	if err = decodeExactJSON(diff, &machineDiff); err != nil || machineDiff.SchemaVersion != "zsvirt.openapi-diff/v1" || machineDiff.BaselineDigest != baselineDigest || machineDiff.CandidateDigest != candidateDigest || machineDiff.Classification != "breaking" || len(machineDiff.Changes) == 0 {
		return errors.New("machine-readable diff is incomplete or unbound")
	}
	var decision struct {
		SchemaVersion   string    `json:"schemaVersion"`
		BaselineDigest  string    `json:"baselineDigest"`
		CandidateDigest string    `json:"candidateDigest"`
		Approved        bool      `json:"approved"`
		ApprovedBy      string    `json:"approvedBy"`
		ApprovedAt      time.Time `json:"approvedAt"`
		ExpiresAt       time.Time `json:"expiresAt"`
		Decision        string    `json:"decision"`
	}
	now := time.Now()
	if err = decodeExactJSON(approval, &decision); err != nil ||
		decision.SchemaVersion != "zsvirt.openapi-breaking-approval/v2" ||
		decision.BaselineDigest != baselineDigest || decision.CandidateDigest != candidateDigest ||
		!decision.Approved || strings.TrimSpace(decision.ApprovedBy) == "" || strings.TrimSpace(decision.Decision) == "" ||
		decision.ApprovedAt.IsZero() || decision.ApprovedAt.After(now) || !now.Before(decision.ExpiresAt) {
		return errors.New("explicit breaking-change approval is incomplete or unbound")
	}
	change := AlphaContractChange{Breaking: true, MachineReadableContractDiff: len(machineDiff.Changes) > 0, MigrationGuide: strings.TrimSpace(string(guide)) != "", ExplicitApproval: decision.Approved, ReleaseNotes: strings.TrimSpace(string(notes)) != ""}
	return change.Validate()
}

func readBoundEvidenceFile(base string, reference evidenceFile, label string) ([]byte, error) {
	if reference.File == "" || filepath.IsAbs(reference.File) || strings.Contains(reference.File, "..") || strings.ContainsAny(reference.File, `/\\`) {
		return nil, fmt.Errorf("unsafe %s file name", label)
	}
	path := filepath.Join(base, reference.File)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", label)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if SHA256Digest(data) != reference.Digest {
		return nil, fmt.Errorf("%s digest mismatch", label)
	}
	return data, nil
}

func decodeExactJSON(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON")
	}
	return nil
}

func Compatibility(baseline, current []byte) string {
	var a, b map[string]any
	if decodeContract(baseline, &a) != nil || decodeContract(current, &b) != nil {
		return "invalid"
	}
	if equalJSON(a, b) {
		return "identical"
	}
	if breakingOpenAPIChange(a, b) {
		return "breaking"
	}
	return "additive"
}

func breakingOpenAPIChange(old, current map[string]any) bool {
	if !equalJSON(old["security"], current["security"]) {
		return true
	}
	requestSchemas := make(map[string]bool)
	for path, oldPath := range toMap(old["paths"]) {
		newPath, exists := toMap(current["paths"])[path]
		if !exists {
			return true
		}
		if !equalJSON(toMap(oldPath)["parameters"], toMap(newPath)["parameters"]) {
			return true
		}
		for method, oldOperation := range toMap(oldPath) {
			if !isMethod(method) {
				continue
			}
			newOperation, exists := toMap(newPath)[method]
			if !exists || breakingOperation(toMap(oldOperation), toMap(newOperation), toMap(oldPath)["parameters"]) {
				return true
			}
			collectRequestSchemas(old, toMap(oldOperation)["requestBody"], make(map[string]bool), requestSchemas)
		}
	}
	for category, oldCategory := range toMap(old["components"]) {
		newCategory, exists := toMap(current["components"])[category]
		if !exists {
			return true
		}
		for name, oldValue := range toMap(oldCategory) {
			newValue, exists := toMap(newCategory)[name]
			if !exists || breakingSchemaValue(oldValue, newValue, category == "schemas") {
				return true
			}
			if category == "schemas" && requestSchemas[name] && restrictsExistingRequestProperty(oldValue, newValue) {
				return true
			}
		}
	}
	return false
}

// Mark schemas reachable from a previously supported request body.
func collectRequestSchemas(document map[string]any, value any, visited, schemas map[string]bool) {
	switch node := value.(type) {
	case map[string]any:
		if ref, ok := node["$ref"].(string); ok && strings.HasPrefix(ref, "#/components/") && !visited[ref] {
			visited[ref] = true
			category, name, ok := strings.Cut(strings.TrimPrefix(ref, "#/components/"), "/")
			if ok && !strings.Contains(name, "/") {
				name = strings.NewReplacer("~1", "/", "~0", "~").Replace(name)
				if category == "schemas" {
					schemas[name] = true
				}
				collectRequestSchemas(document, toMap(toMap(document["components"])[category])[name], visited, schemas)
			}
		}
		for _, child := range node {
			collectRequestSchemas(document, child, visited, schemas)
		}
	case []any:
		for _, child := range node {
			collectRequestSchemas(document, child, visited, schemas)
		}
	}
}

// An open object already accepts an undeclared field. Giving that field a
// schema can reject a previously accepted value even when it remains optional.
func restrictsExistingRequestProperty(old, current any) bool {
	switch node := old.(type) {
	case map[string]any:
		next := toMap(current)
		properties := toMap(node["properties"])
		fallback, declared := node["additionalProperties"]
		if !declared || !equalJSON(fallback, false) {
			for field, rule := range toMap(next["properties"]) {
				if _, exists := properties[field]; exists || equalJSON(fallback, rule) {
					continue
				}
				if equalJSON(rule, false) {
					return true
				}
				for keyword, constraint := range toMap(rule) {
					if addedSchemaConstraint(keyword, constraint) {
						return true
					}
				}
			}
		}
		for key, child := range node {
			if restrictsExistingRequestProperty(child, next[key]) {
				return true
			}
		}
	case []any:
		next := valueAsSlice(current)
		for index, child := range node {
			if index < len(next) && restrictsExistingRequestProperty(child, next[index]) {
				return true
			}
		}
	}
	return false
}

// Only append optional, distinct query or header parameters. Preserve the
// existing sequence and reject overrides of inherited path parameters.
func compatibleParameters(old, current, inherited any) bool {
	if equalJSON(old, current) {
		return true
	}
	before, after := valueAsSlice(old), valueAsSlice(current)
	if (old != nil && before == nil) || len(after) <= len(before) ||
		(inherited != nil && valueAsSlice(inherited) == nil) {
		return false
	}
	for i, p := range before {
		if !equalJSON(p, after[i]) {
			return false
		}
	}
	type key struct{ in, name string }
	seen := make(map[key]bool)
	for _, group := range [][]any{valueAsSlice(inherited), after} {
		for _, item := range group {
			p := toMap(item)
			in, _ := p["in"].(string)
			name, _ := p["name"].(string)
			if _, ref := p["$ref"]; ref || in == "" || strings.TrimSpace(name) == "" {
				return false
			}
			if in == "header" {
				name = strings.ToLower(name)
			}
			k := key{in, name}
			if seen[k] {
				return false
			}
			seen[k] = true
		}
	}
	for _, item := range after[len(before):] {
		p := toMap(item)
		if p["in"] != "query" && p["in"] != "header" {
			return false
		}
		if required, present := p["required"]; present && required != false {
			return false
		}
		if toMap(p["schema"]) == nil {
			return false
		}
	}
	return true
}

func breakingOperation(old, current map[string]any, inherited any) bool {
	if !compatibleParameters(old["parameters"], current["parameters"], inherited) {
		return true
	}
	for _, field := range []string{"operationId", "security", "requestBody"} {
		if !equalJSON(old[field], current[field]) {
			return true
		}
	}
	oldResponses, newResponses := toMap(old["responses"]), toMap(current["responses"])
	for status, oldResponse := range oldResponses {
		newResponse, exists := newResponses[status]
		if !exists || breakingSchemaValue(oldResponse, newResponse, false) {
			return true
		}
	}
	return false
}

func breakingSchemaValue(old, current any, schema bool) bool {
	oldMap, oldIsMap := old.(map[string]any)
	newMap, newIsMap := current.(map[string]any)
	if oldIsMap || newIsMap {
		if !oldIsMap || !newIsMap {
			return true
		}
		if schema {
			for keyword, value := range newMap {
				if _, existed := oldMap[keyword]; !existed && addedSchemaConstraint(keyword, value) {
					return true
				}
			}
		}
		oldRequired := stringSet(oldMap["required"])
		newRequired := stringSet(newMap["required"])
		for name := range newRequired {
			if !oldRequired[name] {
				return true
			}
		}
		for key, oldValue := range oldMap {
			if key == "description" || key == "summary" || key == "example" || key == "examples" || key == "required" {
				continue
			}
			newValue, exists := newMap[key]
			if !exists {
				return true
			}
			switch {
			case key == "properties" || schema && (key == "$defs" || key == "definitions"):
				if breakingSchemaEntries(oldValue, newValue, false, true) {
					return true
				}
			case schema && (key == "patternProperties" || key == "dependentSchemas"):
				if breakingSchemaEntries(oldValue, newValue, true, true) {
					return true
				}
			case schema && (key == "dependentRequired" || key == "dependencies"):
				if breakingSchemaEntries(oldValue, newValue, true, key == "dependencies") {
					return true
				}
			default:
				if breakingSchemaValue(oldValue, newValue, key == "schema" || schema && nestedSchemaKeyword(key)) {
					return true
				}
			}
		}
		return false
	}
	oldSlice, oldIsSlice := old.([]any)
	newSlice, newIsSlice := current.([]any)
	if oldIsSlice || newIsSlice {
		if !oldIsSlice || !newIsSlice {
			return true
		}
		return !equalJSON(oldSlice, newSlice)
	}
	return !equalJSON(old, current)
}

func addedSchemaConstraint(keyword string, value any) bool {
	switch keyword {
	case "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf",
		"minLength", "maxLength", "pattern", "format", "minItems", "maxItems", "minContains", "maxContains",
		"minProperties", "maxProperties", "type", "enum", "const", "$ref", "$dynamicRef", "$recursiveRef",
		"contains", "not", "if", "then", "else", "allOf", "anyOf", "oneOf", "prefixItems",
		"patternProperties", "dependentSchemas", "dependentRequired", "dependencies":
		return true
	case "uniqueItems":
		return !equalJSON(value, false)
	case "items", "additionalItems", "unevaluatedItems", "additionalProperties", "unevaluatedProperties", "propertyNames":
		if object, ok := value.(map[string]any); ok && len(object) == 0 {
			return false
		}
		return !equalJSON(value, true)
	default:
		return false
	}
}

func nestedSchemaKeyword(keyword string) bool {
	switch keyword {
	case "items", "additionalItems", "unevaluatedItems", "contains", "additionalProperties",
		"unevaluatedProperties", "propertyNames", "not", "if", "then", "else", "contentSchema":
		return true
	default:
		return false
	}
}

func breakingSchemaEntries(old, current any, newEntriesBreak, schema bool) bool {
	oldMap, newMap := toMap(old), toMap(current)
	if newEntriesBreak {
		for name := range newMap {
			if _, existed := oldMap[name]; !existed {
				return true
			}
		}
	}
	for name, oldValue := range oldMap {
		newValue, present := newMap[name]
		if !present || breakingSchemaValue(oldValue, newValue, schema) {
			return true
		}
	}
	return false
}

func stringSet(value any) map[string]bool {
	result := map[string]bool{}
	for _, item := range valueAsSlice(value) {
		if text, ok := item.(string); ok {
			result[text] = true
		}
	}
	return result
}

func valueAsSlice(value any) []any {
	items, _ := value.([]any)
	return items
}

func toMap(v any) map[string]any { m, _ := v.(map[string]any); return m }

func equalJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

func isMethod(v string) bool {
	return strings.Contains(" get put post delete patch head options trace ", " "+strings.ToLower(v)+" ")
}
