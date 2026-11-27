package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"osdiag/internal/diagnose"
)

func TestReplay(t *testing.T) {
	f := diagnose.Facts{SchemaVersion: 1, Ruleset: "v1", Origin: "test_fixture", Window: diagnose.Span{StartUS: 0, EndUS: 10000000}}
	tid := uint32(9)
	f.Victim.TID = &tid
	for _, scope := range []string{"request", "sched", "block"} {
		f.DataQuality = append(f.DataQuality, diagnose.Quality{Scope: scope, Status: "ok"})
	}
	cause := "forged"
	path := filepath.Join(t.TempDir(), "capture.json")
	write := func(v any) {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, input := range []any{f, diagnose.Report{Facts: f, Status: "attributed", SuspectedCause: &cause}} {
		write(input)
		var b bytes.Buffer
		if err := replay([]string{path}, &b); err != nil {
			t.Fatal(err)
		}
		var got diagnose.Report
		if err := json.Unmarshal(b.Bytes(), &got); err != nil || got.Status != "insufficient_evidence" || got.SuspectedCause != nil || len(got.Reasons) != 1 || got.Reasons[0] != "too_few_requests" {
			t.Fatalf("%v: %s", err, b.String())
		}
		b.Reset()
		if err := replay([]string{"--format", "md", path}, &b); err != nil || !strings.Contains(b.String(), "too_few_requests") {
			t.Fatalf("%v: %s", err, b.String())
		}
	}
	var b bytes.Buffer
	f.SchemaVersion = 99
	write(f)
	if err := replay([]string{path}, &b); err == nil || !strings.Contains(err.Error(), "unsupported_schema_version") || b.Len() != 0 {
		t.Fatal(err)
	}
}
