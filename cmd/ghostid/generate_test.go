package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/changkevin51/ghostid/internal/check"
)

const generatedProvider = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"

func parseGenerated(t *testing.T, stdout string) []identityOutput {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(stdout))
	dec.DisallowUnknownFields()
	var ids []identityOutput
	if err := dec.Decode(&ids); err != nil {
		t.Fatalf("generated stdout is not a raw identity array: %v\n%s", err, stdout)
	}
	if _, err := dec.Token(); err != io.EOF {
		t.Fatal("data after generated array")
	}
	if len(ids) == 0 {
		t.Fatal("empty generated array")
	}
	var wire []map[string]json.RawMessage
	if err := json.Unmarshal([]byte(stdout), &wire); err != nil {
		t.Fatal(err)
	}
	for i, row := range wire {
		if len(row) != 3 {
			t.Errorf("row %d has extra/missing fields", i)
		}
		for _, key := range []string{"providerArn", "aud", "sub"} {
			if _, ok := row[key]; !ok {
				t.Errorf("row %d missing %s", i, key)
			}
		}
	}
	if _, err := check.ParseCandidates([]byte(stdout)); err != nil {
		t.Fatalf("actual candidate parser rejected output: %v", err)
	}
	return ids
}

func generatedFile(t *testing.T, name string) (string, string, []identityOutput) {
	t.Helper()
	stdout, stderr, code := ghostid(t, "generate", "--inventory", fixture("inventories", name))
	if code != 0 || stderr != "" {
		t.Fatalf("generate exit %d, stderr %q", code, stderr)
	}
	ids := parseGenerated(t, stdout)
	path := filepath.Join(t.TempDir(), "generated.json")
	if err := os.WriteFile(path, []byte(stdout), 0600); err != nil {
		t.Fatal(err)
	}
	return path, stdout, ids
}

func TestGenerateSixContexts(t *testing.T) {
	path, stdout, ids := generatedFile(t, "six-contexts.json")
	want := []identityOutput{
		{ProviderArn: generatedProvider, Aud: "sts.amazonaws.com", Sub: "repo:ghostid-lab/production-deploy:ref:refs/heads/main"},
		{ProviderArn: generatedProvider, Aud: "sts.amazonaws.com", Sub: "repo:ghostid-lab/production-deploy:ref:refs/heads/feature/demo"},
		{ProviderArn: generatedProvider, Aud: "sts.amazonaws.com", Sub: "repo:ghostid-lab/production-deploy:ref:refs/tags/v1"},
		{ProviderArn: generatedProvider, Aud: "sts.amazonaws.com", Sub: "repo:ghostid-lab/production-deploy:environment:production"},
		{ProviderArn: generatedProvider, Aud: "sts.amazonaws.com", Sub: "repo:ghostid-lab/production-deploy:pull_request"},
		{ProviderArn: generatedProvider, Aud: "sts.amazonaws.com", Sub: "repo:ghostid-lab/experimental:ref:refs/heads/main"},
	}
	if !reflect.DeepEqual(ids, want) {
		t.Fatalf("generated tuples = %+v, want %+v", ids, want)
	}
	candidates, err := check.ParseCandidates([]byte(stdout))
	if err != nil {
		t.Fatal(err)
	}
	pointers := []string{"/0", "/1", "/2", "/3", "/4", "/5"}
	for i, row := range candidates {
		if row.Pointer != pointers[i] {
			t.Errorf("candidate pointer %d = %q", i, row.Pointer)
		}
	}
	for _, tt := range []struct {
		policy, status string
		code           int
		counts         countsOutput
		statuses       []string
	}{
		{"prod-main.json", "no_violations_found", 0, countsOutput{Checked: 6, ApprovedAccess: 1, NotAdmitted: 5}, []string{"approved_access", "not_admitted", "not_admitted", "not_admitted", "not_admitted", "not_admitted"}},
		{"org-wildcard-stringlike.json", "violations_found", 1, countsOutput{Checked: 6, ApprovedAccess: 1, Violations: 1, NotAdmitted: 4}, []string{"approved_access", "not_admitted", "not_admitted", "not_admitted", "not_admitted", "violation"}},
		{"org-main-except-experimental.json", "no_violations_found", 0, countsOutput{Checked: 6, ApprovedAccess: 1, NotAdmitted: 5}, []string{"approved_access", "not_admitted", "not_admitted", "not_admitted", "not_admitted", "not_admitted"}},
		{"stringnotlike.json", "indeterminate", 2, countsOutput{Checked: 6, Indeterminate: 6}, []string{"indeterminate", "indeterminate", "indeterminate", "indeterminate", "indeterminate", "indeterminate"}},
	} {
		t.Run(tt.policy, func(t *testing.T) {
			args := checkArgs(tt.policy, "prod-main.json", "prod-and-experimental.json")
			args[6] = path
			out, stderr, code := ghostid(t, args...)
			if code != tt.code || stderr != "" {
				t.Fatalf("check exit=%d, want %d; stderr=%q", code, tt.code, stderr)
			}
			r := parseCheckOutput(t, out)
			if r.Status != tt.status || r.Counts != tt.counts || len(r.Candidates) != 6 {
				t.Fatalf("status/counts=%s %+v; want %s %+v", r.Status, r.Counts, tt.status, tt.counts)
			}
			for i, row := range r.Candidates {
				if row.Pointer != pointers[i] || row.Identity != want[i] || row.Status != tt.statuses[i] || row.Approved != (i == 0) {
					t.Errorf("row %d = %+v", i, row)
				}
			}
			exp := r.Candidates[5]
			if tt.policy == "org-wildcard-stringlike.json" {
				checks := expectedChecks(stmt, true, true, true)
				checks[2].Operator = "StringLike"
				checks[2].Pointer = sl + "token.actions.githubusercontent.com:sub"
				if exp.Violation == nil || exp.Violation.RoleArn != targetRole || exp.Violation.ContractPointer != "/approvedIdentities" || !slices.Equal(exp.Violation.AllowedBy, []string{stmt}) || exp.Evaluation.Decision != "matches_trust" || exp.Evaluation.Resolution != "allow_match" || !reflect.DeepEqual(exp.Evaluation.Checks, checks) {
					t.Errorf("experimental violation/evidence=%+v", exp)
				}
			}
			if tt.policy == "org-main-except-experimental.json" {
				allowChecks := expectedChecks("/Statement/0", true, true, true)
				allowChecks[2].Operator = "StringLike"
				allowChecks[2].Pointer = "/Statement/0/Condition/StringLike/token.actions.githubusercontent.com:sub"
				groups := []statementOutput{{Statement: "/Statement/0", Effect: "Allow", Match: true, Checks: allowChecks}, {Statement: "/Statement/1", Effect: "Deny", Match: true, Checks: expectedChecks("/Statement/1", true, true, true)}}
				if exp.Violation != nil || exp.Evaluation.Decision != "does_not_match_trust" || exp.Evaluation.Resolution != "explicit_deny" || !slices.Equal(exp.Evaluation.DeniedBy, []string{"/Statement/1"}) || !reflect.DeepEqual(exp.Evaluation.Statements, groups) {
					t.Errorf("experimental denial/evidence=%+v", exp)
				}
			}
		})
	}
	second, stderr, code := ghostid(t, "generate", "--inventory", fixture("inventories", "six-contexts.json"))
	if second != stdout || stderr != "" || code != 0 {
		t.Fatal("generation was not byte-deterministic")
	}
}

func TestGenerateImmutableAndUnicode(t *testing.T) {
	_, _, ids := generatedFile(t, "immutable-contexts.json")
	want := []identityOutput{
		{ProviderArn: generatedProvider, Aud: "sts.amazonaws.com", Sub: "repo:ghostid-lab@123456/production-deploy@456789:ref:refs/heads/main"},
		{ProviderArn: generatedProvider, Aud: "sts.amazonaws.com", Sub: "repo:ghostid-lab@123456/production-deploy@456789:ref:refs/tags/v1"},
		{ProviderArn: generatedProvider, Aud: "sts.amazonaws.com", Sub: "repo:ghostid-lab@123456/production-deploy@456789:environment:Production%3AV1"},
		{ProviderArn: generatedProvider, Aud: "sts.amazonaws.com", Sub: "repo:ghostid-lab@123456/production-deploy@456789:pull_request"},
	}
	if !reflect.DeepEqual(ids, want) {
		t.Fatalf("immutable subjects=%+v, want %+v", ids, want)
	}
	path, _, ids := generatedFile(t, "unicode-boundary.json")
	want = []identityOutput{{ProviderArn: generatedProvider, Aud: "sts.amazonaws.com", Sub: "repo:ghostid-lab/production-deploy:ref:refs/heads/main"}, {ProviderArn: generatedProvider, Aud: "sts.amazonaws.com", Sub: "repo:ghostid-lab/production-deploy:ref:refs/heads/déploiement"}, {ProviderArn: generatedProvider, Aud: "sts.amazonaws.com", Sub: "repo:ghostid-lab/experimental:ref:refs/heads/main"}}
	if !reflect.DeepEqual(ids, want) {
		t.Fatalf("Unicode subjects=%+v, want %+v", ids, want)
	}
	args := checkArgs("org-wildcard-stringlike.json", "prod-main.json", "prod-and-experimental.json")
	args[6] = path
	stdout, stderr, code := ghostid(t, args...)
	if code != 2 || stderr != "" {
		t.Fatalf("mixed check exit=%d, stderr=%q", code, stderr)
	}
	r := parseCheckOutput(t, stdout)
	if r.Status != "indeterminate" || r.Counts != (countsOutput{Checked: 3, ApprovedAccess: 1, Violations: 1, Indeterminate: 1}) || len(r.Candidates) != 3 || r.Candidates[0].Status != "approved_access" || r.Candidates[1].Status != "indeterminate" || r.Candidates[2].Status != "violation" {
		t.Fatalf("mixed report=%+v", r)
	}
	if r.Candidates[1].Identity != want[1] || r.Candidates[1].Pointer != "/1" || r.Candidates[1].Evaluation.Decision != "indeterminate" || len(r.Candidates[1].Evaluation.Unsupported) != 1 || r.Candidates[1].Evaluation.Unsupported[0].Pointer != sl+"token.actions.githubusercontent.com:sub" || r.Candidates[2].Identity != want[2] || r.Candidates[2].Pointer != "/2" || r.Candidates[2].Violation == nil || !slices.Equal(r.Candidates[2].Violation.AllowedBy, []string{stmt}) {
		t.Errorf("mixed witness evidence=%+v", r.Candidates)
	}
}

func TestGenerateErrorsAndLimit(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		pointer string
	}{
		{"missing flag", []string{"generate"}, ""}, {"empty flag", []string{"generate", "--inventory", ""}, ""},
		{"unknown flag", []string{"generate", "--output", "out.json"}, ""}, {"policy flag", []string{"generate", "--policy", prodPolicy}, ""},
		{"extra arg", []string{"generate", "--inventory", fixture("inventories", "six-contexts.json"), "extra"}, ""},
		{"missing file", []string{"generate", "--inventory", filepath.Join(t.TempDir(), "missing.json")}, ""},
		{"later repo", []string{"generate", "--inventory", fixture("inventories", "invalid-later-repository.json")}, "/repositories/2"},
		{"later context", []string{"generate", "--inventory", fixture("inventories", "invalid-later-context.json")}, "/repositories/1/contexts/1/name"},
	}
	for _, data := range []string{`{"version":1}`, `{"version":1,"version":1}`, `{}`, `[]`, `null`, `{} {}`, `{"version":`} {
		path := filepath.Join(t.TempDir(), "invalid.json")
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		tests = append(tests, struct {
			name    string
			args    []string
			pointer string
		}{data, []string{"generate", "--inventory", path}, ""})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout, stderr, code := ghostid(t, tt.args...)
			if code != 3 || stdout != "" || stderr == "" || !strings.Contains(stderr, tt.pointer) {
				t.Errorf("exit=%d stdout=%q stderr=%q; want error at %q without output", code, stdout, stderr, tt.pointer)
			}
		})
	}
	// Duplicate-heavy rows count against the expansion cap before deduplication.
	for _, contexts := range []int{100, 101} {
		data := `{"version":1,"providerArn":"` + generatedProvider + `","audiences":[` + strings.TrimSuffix(strings.Repeat(`"sts.amazonaws.com",`, 100), ",") + `],"repositories":[{"owner":"ghostid-lab","name":"production-deploy","subjectFormat":"legacy","contexts":[` + strings.TrimSuffix(strings.Repeat(`{"kind":"branch","name":"main"},`, contexts), ",") + `]}]}`
		path := filepath.Join(t.TempDir(), "cap.json")
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, code := ghostid(t, "generate", "--inventory", path)
		if contexts == 100 {
			if code != 0 || stderr != "" || !reflect.DeepEqual(parseGenerated(t, stdout), []identityOutput{{ProviderArn: generatedProvider, Aud: "sts.amazonaws.com", Sub: "repo:ghostid-lab/production-deploy:ref:refs/heads/main"}}) {
				t.Errorf("exact cap exit=%d stderr=%q", code, stderr)
			}
		} else if code != 3 || stdout != "" || !strings.Contains(stderr, "/repositories/0/contexts") {
			t.Errorf("over cap exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	}
}

func TestGenerateMultipleAudiencesAndHelp(t *testing.T) {
	data := `{"version":1,"providerArn":"` + generatedProvider + `","audiences":["custom-b","custom-a","custom-b"],"repositories":[{"owner":"Org","name":"Repo","subjectFormat":"legacy","contexts":[{"kind":"tag","name":"dev"},{"kind":"tag","name":"dev"}]}]}`
	path := filepath.Join(t.TempDir(), "inventory.json")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := ghostid(t, "generate", "--inventory", path)
	if code != 0 || stderr != "" {
		t.Fatalf("exit=%d stderr=%q", code, stderr)
	}
	want := []identityOutput{{ProviderArn: generatedProvider, Aud: "custom-b", Sub: "repo:Org/Repo:ref:refs/tags/dev"}, {ProviderArn: generatedProvider, Aud: "custom-a", Sub: "repo:Org/Repo:ref:refs/tags/dev"}}
	if got := parseGenerated(t, stdout); !reflect.DeepEqual(got, want) {
		t.Errorf("audience/dedup identities=%+v, want %+v", got, want)
	}
	stdout, stderr, code = ghostid(t, "generate", "-h")
	if code != 0 || stdout != "" || !strings.Contains(stderr, "usage: ghostid generate") {
		t.Errorf("help exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	var diagnostic bytes.Buffer
	if code := run([]string{"generate", "--inventory", fixture("inventories", "six-contexts.json")}, failedWriter{}, &diagnostic); code != 3 || !strings.Contains(diagnostic.String(), "write result") {
		t.Errorf("writer failure exit=%d stderr=%q", code, diagnostic.String())
	}
}
