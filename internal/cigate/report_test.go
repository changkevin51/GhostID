package cigate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// Handwritten projection: intentionally contains no detailed policy evidence.
const projection = `{
 "version":1,"status":"no_new_violations_found","scope":"supplied_candidates","roleArn":"role",
 "counts":{"compared":1,"access_added":0,"access_removed":0,"unchanged_admitted":1,"unchanged_not_admitted":0,"indeterminate":0,"new_violations":0,"resolved_violations":0,"persistent_violations":1,"no_violation":0},
 "before":{"status":"violations_found","scope":"supplied_candidates","roleArn":"role","counts":{"checked":1,"approved_access":0,"violations":1,"not_admitted":0,"indeterminate":0},"candidates":[{}]},
 "after":{"status":"violations_found","scope":"supplied_candidates","roleArn":"role","counts":{"checked":1,"approved_access":0,"violations":1,"not_admitted":0,"indeterminate":0},"candidates":[{}]},
 "changes":[{}]
}`

func TestReportProjection(t *testing.T) {
	c, err := validateJSON([]byte(projection), "role", 1, 0)
	if err != nil || c.Counts.PersistentViolations != 1 || c.AfterViolations != 1 {
		t.Fatalf("persistent violation projection: %+v %v", c, err)
	}
	for _, mutation := range []struct{ old, new string }{
		{`"version":1`, `"version":2`},
		{`"status":"no_new_violations_found"`, `"status":"unknown"`},
		{`"no_violation":0`, `"no_violation":1`},
		{`"checked":1`, `"checked":0`},
		{`"new_violations":0,`, ""},
		{`"indeterminate":0`, `"indeterminate":-1`},
		{`"access_added":0`, `"access_added":0.0`},
		{`"compared":1`, `"compared":null`},
		{`"changes":[{}]`, `"changes":[]`},
	} {
		data := strings.Replace(projection, mutation.old, mutation.new, 1)
		if _, err := validateJSON([]byte(data), "role", 1, 0); err == nil {
			t.Fatalf("accepted contradictory projection: %s", data)
		}
	}
	for _, invalid := range []string{projection + "{}", strings.Replace(projection, `"version":1`, `"version":1,"version":1`, 1)} {
		if _, err := validateJSON([]byte(invalid), "role", 1, 0); err == nil {
			t.Fatal("strict decoder bypassed")
		}
	}
	if _, err := validateJSON([]byte(projection), "other role", 1, 0); err == nil {
		t.Fatal("wrong role accepted")
	}
	if _, err := validateJSON([]byte(projection), "role", 1, 1); err == nil {
		t.Fatal("wrong native exit accepted")
	}
	// A known after violation with unknown before is retained, not counted new.
	var m map[string]any
	if err := json.Unmarshal([]byte(projection), &m); err != nil {
		t.Fatal(err)
	}
	m["status"] = "indeterminate"
	cm := m["counts"].(map[string]any)
	cm["unchanged_admitted"], cm["persistent_violations"], cm["indeterminate"] = 0, 0, 1
	bm := m["before"].(map[string]any)
	bm["status"] = "indeterminate"
	bc := bm["counts"].(map[string]any)
	bc["violations"], bc["indeterminate"] = 0, 1
	data, _ := json.Marshal(m)
	c, err = validateJSON(data, "role", 1, 2)
	if err != nil || c.AfterViolations != 1 || c.Counts.NewViolations+c.Counts.PersistentViolations != 0 {
		t.Fatalf("unknown-before findings lost: %+v %v", c, err)
	}
}

func TestTextProtocol(t *testing.T) {
	valid := "GhostID diff\nstatus: indeterminate\n\nrecorded evidence\n\noverall diff status: indeterminate\n"
	if err := validateText([]byte(valid), "indeterminate"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", valid + "\n", strings.ReplaceAll(valid, "\n", "\r\n"), valid + "\x1b", strings.Replace(valid, "recorded", "é", 1)} {
		if err := validateText([]byte(bad), "indeterminate"); err == nil {
			t.Fatalf("accepted invalid text %q", bad)
		}
	}
}

func TestSummary(t *testing.T) {
	base, head, evaluator, hash := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("a", 40), strings.Repeat("c", 64)
	zero := 0
	m := Metadata{Status: "passed", Stage: "complete", BaseSHA: &base, HeadSHA: &head, EvaluatorSHA: &evaluator, EvaluatorSHA256: &hash,
		Exits: Exits{&zero, &zero, &zero}, ArtifactName: "local-ci-reports", GateExit: 0,
		Comparison: &Comparison{Status: "no_new_violations_found", Counts: Counts{Compared: 6, PersistentViolations: 1}, BeforeStatus: "violations_found", AfterStatus: "violations_found", AfterViolations: 1}}
	data := summary(m)
	for _, want := range []string{"Analysis status: **passed**; gate exit: **0**.", "Native exits: generate=0, diff JSON=0, diff text=0.",
		"Compared: 6; indeterminate: 0.", "New violations: 0; persistent: 1; resolved: 0.", "Current violations remain despite no new",
		"after check: violations_found; after definite violations: 1."} {
		if !bytes.Contains(data, []byte(want)) {
			t.Fatalf("summary omits %q: %s", want, data)
		}
	}
	hostile := "<script>\n::error:: **approval** [link](evil) `code` \\ \u202e \u200b"
	m.Config = &Config{Policy: hostile, Contract: strings.Repeat(hostile, 1000), RoleArn: hostile}
	m.Errors = []Failure{{"diff", "error", hostile}}
	data = summary(m)
	if len(data) > 8192 || bytes.Contains(data, []byte("<script>")) || bytes.Contains(data, []byte("\n::error::")) ||
		bytes.Contains(data, []byte("**approval**")) || bytes.Contains(data, []byte("[link]")) || bytes.Contains(data, []byte("\u202e")) {
		t.Fatalf("unsafe or excessive summary: %s", data)
	}
	if !bytes.Contains(data, []byte("&#34;&lt;script&gt;&#92;n")) || !bytes.Contains(data, []byte("&#92;u202e")) {
		t.Fatalf("quoting lost original escapes: %s", data)
	}
	for n := 0; n < 50; n++ {
		if got := summary(m); !bytes.Equal(got, data) {
			t.Fatal("summary nondeterministic")
		}
	}
	if len(summary(Metadata{Status: "orchestration_error", ArtifactName: "local-ci-reports", GateExit: 3})) == 0 {
		t.Fatal(fmt.Errorf("missing failure summary"))
	}
}
