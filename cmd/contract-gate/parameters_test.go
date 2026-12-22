package main

import (
	"strings"
	"testing"
)

func TestOperationParameters(t *testing.T) {
	const original = `{"in":"query","name":"limit","schema":{"type":"integer"}}`
	const query = `{"in":"query","name":"cursor","schema":{"type":"string"}}`
	const header = `{"in":"header","name":"X-Facts","required":false,"schema":{"type":"string"}}`
	document := func(parameters string) []byte {
		return []byte(strings.Replace(baseline, `"post":{}`, `"post":{"parameters":[`+parameters+`]}`, 1))
	}
	old := document(original + "," + header)
	for _, tc := range []struct {
		name, params string
		compatible   bool
	}{
		{"append query and header", original + "," + header + "," + query + "," + strings.Replace(header, "X-Facts", "X-Extra", 1), true},
		{"required", original + "," + header + "," + strings.Replace(query, `"in"`, `"required":true,"in"`, 1), false},
		{"duplicate header", original + "," + header + "," + strings.ToLower(header), false},
		{"duplicate query", original + "," + header + "," + original, false},
		{"change existing", strings.Replace(original, "integer", "string", 1) + "," + header + "," + query, false},
		{"remove", original, false},
		{"reorder", header + "," + original, false},
		{"path", original + "," + header + "," + strings.Replace(query, "query", "path", 1), false},
		{"reference", original + "," + header + `,{"$ref":"#/components/parameters/P"}`, false},
		{"malformed required", original + "," + header + "," + strings.Replace(query, `"in"`, `"required":"false","in"`, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := compare(old, document(tc.params), "", "")
			if tc.compatible {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "requires signed approval") {
				t.Fatalf("expected breaking change to require approval, got %v", err)
			}
		})
	}
}

func TestInheritedParameterCannotBeOverridden(t *testing.T) {
	const inherited = `"parameters":[{"name":"limit","in":"query","schema":{"type":"integer"}}]`
	old := strings.Replace(baseline, `"post":{}`, inherited+`,"post":{}`, 1)
	for _, candidate := range []string{
		strings.Replace(old, `"post":{}`, `"post":{`+inherited+`}`, 1),
		strings.Replace(old, `"limit"`, `"pageSize"`, 1),
	} {
		err := compare([]byte(old), []byte(candidate), "", "")
		if err == nil || !strings.Contains(err.Error(), "requires signed approval") {
			t.Fatalf("expected inherited parameter protection, got %v", err)
		}
	}
}
