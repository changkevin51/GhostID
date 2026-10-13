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
)

const targetRole = "arn:aws:iam::123456789012:role/production-deploy"

type identityOutput struct {
	ProviderArn string `json:"providerArn"`
	Aud         string `json:"aud"`
	Sub         string `json:"sub"`
}

type countsOutput struct {
	Checked        int `json:"checked"`
	ApprovedAccess int `json:"approved_access"`
	Violations     int `json:"violations"`
	NotAdmitted    int `json:"not_admitted"`
	Indeterminate  int `json:"indeterminate"`
}

type violationOutput struct {
	RoleArn         string   `json:"roleArn"`
	ContractPointer string   `json:"contract_pointer"`
	AllowedBy       []string `json:"allowed_by"`
	Reason          string   `json:"reason"`
}

type candidateOutput struct {
	Pointer    string           `json:"pointer"`
	Identity   identityOutput   `json:"identity"`
	Approved   bool             `json:"approved"`
	Status     string           `json:"status"`
	Evaluation output           `json:"evaluation"`
	Violation  *violationOutput `json:"violation"`
}

type checkOutputReport struct {
	Status     string            `json:"status"`
	Scope      string            `json:"scope"`
	RoleArn    string            `json:"roleArn"`
	Counts     countsOutput      `json:"counts"`
	Candidates []candidateOutput `json:"candidates"`
}

func parseCheckOutput(t *testing.T, stdout string) checkOutputReport {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(stdout))
	dec.DisallowUnknownFields()
	var r checkOutputReport
	if err := dec.Decode(&r); err != nil {
		t.Fatalf("undocumented check JSON: %v\n%s", err, stdout)
	}
	if _, err := dec.Token(); err != io.EOF {
		t.Fatal("data after the check JSON document")
	}
	if r.Scope != "supplied_candidates" || r.RoleArn != targetRole || len(r.Candidates) == 0 {
		t.Fatalf("report metadata = %+v", r)
	}
	var wire map[string]json.RawMessage
	if err := json.Unmarshal([]byte(stdout), &wire); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"status", "scope", "roleArn", "counts", "candidates"} {
		if _, ok := wire[field]; !ok {
			t.Errorf("missing field %s", field)
		}
	}
	var counts map[string]json.RawMessage
	if err := json.Unmarshal(wire["counts"], &counts); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"checked", "approved_access", "violations", "not_admitted", "indeterminate"} {
		if _, ok := counts[field]; !ok {
			t.Errorf("missing count %s", field)
		}
	}
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(wire["candidates"], &rows); err != nil {
		t.Fatal(err)
	}
	for i, row := range rows {
		for _, field := range []string{"pointer", "identity", "approved", "status", "evaluation"} {
			if _, ok := row[field]; !ok {
				t.Errorf("row %d missing %s", i, field)
			}
		}
		parseOutput(t, string(row["evaluation"]))
		_, present := row["violation"]
		if present != (r.Candidates[i].Status == "violation") {
			t.Errorf("row %d violation field presence = %v", i, present)
		}
	}
	return r
}

func checkArgs(policy, contract, candidates string) []string {
	return []string{"check", "--policy", fixture("policies", policy), "--contract", fixture("contracts", contract), "--identities", fixture("candidates", candidates), "--role", targetRole}
}

func TestCheckEvaluations(t *testing.T) {
	tests := []struct {
		name, policy, contract, candidates, status string
		code                                       int
		counts                                     countsOutput
		statuses                                   []string
		approved                                   []bool
		decisions, resolutions                     []string
	}{
		{"narrow", "prod-main.json", "prod-main.json", "prod-and-experimental.json", "no_violations_found", 0, countsOutput{Checked: 2, ApprovedAccess: 1, NotAdmitted: 1}, []string{"approved_access", "not_admitted"}, []bool{true, false}, []string{"matches_trust", "does_not_match_trust"}, []string{"allow_match", "no_allow_match"}},
		{"broad violation", "org-wildcard-stringlike.json", "prod-main.json", "prod-and-experimental.json", "violations_found", 1, countsOutput{Checked: 2, ApprovedAccess: 1, Violations: 1}, []string{"approved_access", "violation"}, []bool{true, false}, []string{"matches_trust", "matches_trust"}, []string{"allow_match", "allow_match"}},
		{"deny correction", "org-main-except-experimental.json", "prod-main.json", "prod-and-experimental.json", "no_violations_found", 0, countsOutput{Checked: 2, ApprovedAccess: 1, NotAdmitted: 1}, []string{"approved_access", "not_admitted"}, []bool{true, false}, []string{"matches_trust", "does_not_match_trust"}, []string{"allow_match", "explicit_deny"}},
		{"approved denied", "org-main-except-experimental.json", "prod-and-experimental.json", "prod-and-experimental.json", "no_violations_found", 0, countsOutput{Checked: 2, ApprovedAccess: 1, NotAdmitted: 1}, []string{"approved_access", "not_admitted"}, []bool{true, true}, []string{"matches_trust", "does_not_match_trust"}, []string{"allow_match", "explicit_deny"}},
		{"approved nonmatching", "prod-main.json", "prod-and-experimental.json", "prod-and-experimental.json", "no_violations_found", 0, countsOutput{Checked: 2, ApprovedAccess: 1, NotAdmitted: 1}, []string{"approved_access", "not_admitted"}, []bool{true, true}, []string{"matches_trust", "does_not_match_trust"}, []string{"allow_match", "no_allow_match"}},
		{"unsupported", "stringnotlike.json", "prod-main.json", "prod-and-experimental.json", "indeterminate", 2, countsOutput{Checked: 2, Indeterminate: 2}, []string{"indeterminate", "indeterminate"}, []bool{true, false}, []string{"indeterminate", "indeterminate"}, []string{"", ""}},
		{"mixed violation and indeterminate", "org-wildcard-stringlike.json", "prod-main.json", "prod-experimental-unicode.json", "indeterminate", 2, countsOutput{Checked: 3, ApprovedAccess: 1, Violations: 1, Indeterminate: 1}, []string{"approved_access", "violation", "indeterminate"}, []bool{true, false, false}, []string{"matches_trust", "matches_trust", "indeterminate"}, []string{"allow_match", "allow_match", ""}},
		{"wider approval", "org-wildcard-stringlike.json", "prod-and-experimental.json", "prod-and-experimental.json", "no_violations_found", 0, countsOutput{Checked: 2, ApprovedAccess: 2}, []string{"approved_access", "approved_access"}, []bool{true, true}, []string{"matches_trust", "matches_trust"}, []string{"allow_match", "allow_match"}},
		{"nobody approved", "org-wildcard-stringlike.json", "nobody.json", "prod-and-experimental.json", "violations_found", 1, countsOutput{Checked: 2, Violations: 2}, []string{"violation", "violation"}, []bool{false, false}, []string{"matches_trust", "matches_trust"}, []string{"allow_match", "allow_match"}},
		{"duplicate rows", "org-wildcard-stringlike.json", "prod-main.json", "duplicates.json", "violations_found", 1, countsOutput{Checked: 3, ApprovedAccess: 1, Violations: 2}, []string{"approved_access", "violation", "violation"}, []bool{true, false, false}, []string{"matches_trust", "matches_trust", "matches_trust"}, []string{"allow_match", "allow_match", "allow_match"}},
		{"later matching Allow", "prod-or-experimental.json", "prod-main.json", "prod-and-experimental.json", "violations_found", 1, countsOutput{Checked: 2, ApprovedAccess: 1, Violations: 1}, []string{"approved_access", "violation"}, []bool{true, false}, []string{"matches_trust", "matches_trust"}, []string{"allow_match", "allow_match"}},
	}
	pointers := []string{"/0", "/1", "/2"}
	const p = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
	const s = "repo:ghostid-lab/production-deploy:ref:refs/heads/main"
	const e = "repo:ghostid-lab/experimental:ref:refs/heads/main"
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := checkArgs(tt.policy, tt.contract, tt.candidates)
			stdout, stderr, code := ghostid(t, args...)
			if code != tt.code || stderr != "" {
				t.Fatalf("exit = %d, want %d; stderr %q", code, tt.code, stderr)
			}
			r := parseCheckOutput(t, stdout)
			if r.Status != tt.status || r.Counts != tt.counts || len(r.Candidates) != len(tt.statuses) {
				t.Fatalf("status/counts = %s %+v, want %s %+v", r.Status, r.Counts, tt.status, tt.counts)
			}
			for i, row := range r.Candidates {
				sub := s
				if i == 1 {
					sub = e
				}
				if i == 2 {
					sub = e
					if tt.candidates == "prod-experimental-unicode.json" {
						sub = "repo:ghostid-lab/production-deploy:ref:refs/heads/déploiement"
					}
				}
				if row.Pointer != pointers[i] || row.Identity != (identityOutput{ProviderArn: p, Aud: "sts.amazonaws.com", Sub: sub}) || row.Status != tt.statuses[i] || row.Approved != tt.approved[i] || row.Evaluation.Decision != tt.decisions[i] || row.Evaluation.Resolution != tt.resolutions[i] {
					t.Errorf("row %d = %+v", i, row)
				}
				if row.Status == "violation" {
					allowed := []string{"/Statement/0"}
					if tt.policy == "prod-or-experimental.json" && i == 1 {
						allowed = []string{"/Statement/1"}
					}
					if row.Violation == nil || row.Violation.RoleArn != targetRole || row.Violation.ContractPointer != "/approvedIdentities" || !slices.Equal(row.Violation.AllowedBy, allowed) || row.Violation.Reason == "" {
						t.Errorf("violation evidence = %+v", row.Violation)
					}
				}
				if row.Evaluation.Resolution == "explicit_deny" && !slices.Equal(row.Evaluation.DeniedBy, []string{"/Statement/1"}) {
					t.Errorf("denial evidence = %+v", row.Evaluation)
				}
				if tt.policy == "prod-or-experimental.json" {
					groups := []statementOutput{{Statement: "/Statement/0", Effect: "Allow", Match: i == 0, Checks: expectedChecks("/Statement/0", true, true, i == 0)}, {Statement: "/Statement/1", Effect: "Allow", Match: i == 1, Checks: expectedChecks("/Statement/1", true, true, i == 1)}}
					if !reflect.DeepEqual(row.Evaluation.Statements, groups) {
						t.Errorf("groups = %+v, want %+v", row.Evaluation.Statements, groups)
					}
				}
			}
			second, secondErr, secondCode := ghostid(t, args...)
			if second != stdout || secondErr != "" || secondCode != tt.code {
				t.Error("repeated check output changed")
			}
		})
	}
}

func TestCheckInputErrors(t *testing.T) {
	base := checkArgs("org-wildcard-stringlike.json", "prod-main.json", "prod-and-experimental.json")
	tests := []struct {
		name       string
		args       []string
		diagnostic string
	}{
		{"invalid later candidate", checkArgs("org-wildcard-stringlike.json", "prod-main.json", "invalid-later-entry.json"), "/1"},
		{"invalid later approved", checkArgs("org-wildcard-stringlike.json", "invalid-later-entry.json", "prod-and-experimental.json"), "/approvedIdentities/1"},
		{"invalid wins over indeterminate", checkArgs("stringnotlike.json", "prod-main.json", "invalid-later-entry.json"), "/1"},
		{"malformed policy", checkArgs("matching-plus-invalid-statement.json", "prod-main.json", "prod-and-experimental.json"), "/Statement/1"},
		{"unknown flag", append(slices.Clone(base), "--unknown", "x"), ""},
		{"extra argument", append(slices.Clone(base), "extra"), ""},
	}
	for _, index := range []int{2, 4, 6, 8} {
		args := slices.Clone(base)
		args[index] = ""
		tests = append(tests, struct {
			name       string
			args       []string
			diagnostic string
		}{"empty flag " + base[index-1], args, ""})
		args = append(slices.Clone(base[:index-1]), base[index+1:]...)
		tests = append(tests, struct {
			name       string
			args       []string
			diagnostic string
		}{"missing flag " + base[index-1], args, ""})
		if index != 8 {
			args = slices.Clone(base)
			args[index] = filepath.Join(t.TempDir(), "missing.json")
			tests = append(tests, struct {
				name       string
				args       []string
				diagnostic string
			}{"unreadable " + base[index-1], args, ""})
		}
	}
	for _, label := range []string{"arn:aws:iam::123456789012:role/other", "bad", targetRole + " "} {
		args := slices.Clone(base)
		args[8] = label
		tests = append(tests, struct {
			name       string
			args       []string
			diagnostic string
		}{"role " + label, args, "--role"})
	}
	for _, tt := range []struct {
		name, data string
		flagIndex  int
		diagnostic string
	}{
		{"empty candidates", "[]", 6, ""}, {"object candidates", "{}", 6, ""}, {"later missing sub", `[{"providerArn":"p","aud":"a","sub":"s"},{"providerArn":"p","aud":"a"}]`, 6, "/1/sub"},
		{"candidate duplicate", `[{"providerArn":"p","aud":"a","sub":"s","sub":"t"}]`, 6, "duplicate key"},
		{"contract unknown", `{"version":1,"roleArn":"` + targetRole + `","approvedIdentities":[],"extra":1}`, 4, "/extra"},
		{"contract missing approved", `{"version":1,"roleArn":"` + targetRole + `"}`, 4, "/approvedIdentities"},
		{"unsupported contract version", `{"version":2,"roleArn":"` + targetRole + `","approvedIdentities":[]}`, 4, "/version"},
		{"contract duplicate", `{"version":1,"version":1}`, 4, "duplicate key"},
		{"contract trailing", `{} {}`, 4, ""},
	} {
		path := filepath.Join(t.TempDir(), "input.json")
		if err := os.WriteFile(path, []byte(tt.data), 0600); err != nil {
			t.Fatal(err)
		}
		args := slices.Clone(base)
		args[tt.flagIndex] = path
		tests = append(tests, struct {
			name       string
			args       []string
			diagnostic string
		}{tt.name, args, tt.diagnostic})
	}
	for _, tt := range tests {
		for _, format := range []string{"", "json", "text"} {
			t.Run(tt.name+"/"+format, func(t *testing.T) {
				args := slices.Clone(tt.args)
				if format != "" {
					args = append(args, "--format", format)
				}
				stdout, stderr, code := ghostid(t, args...)
				if code != 3 || stdout != "" || stderr == "" || !strings.Contains(stderr, tt.diagnostic) {
					t.Errorf("exit = %d, stdout %q, stderr %q; want error %q without partial report", code, stdout, stderr, tt.diagnostic)
				}
			})
		}
	}
}

func TestCheckHelp(t *testing.T) {
	stdout, stderr, code := ghostid(t, "check", "-h")
	if code != 0 || stdout != "" || !strings.Contains(stderr, "usage: ghostid check") {
		t.Errorf("exit = %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestCheckAlternativesAndInputOrder(t *testing.T) {
	const p = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
	const s = "repo:ghostid-lab/production-deploy:ref:refs/heads/main"
	const release = "repo:ghostid-lab/production-deploy:ref:refs/heads/release"
	path := filepath.Join(t.TempDir(), "candidates.json")
	ordered := `[{"providerArn":"` + p + `","aud":"sts.amazonaws.com","sub":"` + s + `"},{"providerArn":"` + p + `","aud":"sts.amazonaws.com","sub":"` + release + `"}]`
	reorderedKeys := `[{"sub":"` + s + `","aud":"sts.amazonaws.com","providerArn":"` + p + `"},{"sub":"` + release + `","aud":"sts.amazonaws.com","providerArn":"` + p + `"}]`
	var first string
	for _, data := range []string{ordered, reorderedKeys} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		args := checkArgs("prod-main-release.json", "prod-main.json", "prod-and-experimental.json")
		args[6] = path
		stdout, stderr, code := ghostid(t, args...)
		if code != 1 || stderr != "" {
			t.Fatalf("exit = %d, stderr %q", code, stderr)
		}
		r := parseCheckOutput(t, stdout)
		if r.Status != "violations_found" || r.Counts != (countsOutput{Checked: 2, ApprovedAccess: 1, Violations: 1}) {
			t.Fatalf("result = %+v", r)
		}
		at := se + "token.actions.githubusercontent.com:sub"
		want := expectedChecks(stmt, true, true, true)
		want[2].Alternatives = []alternativeOutput{{Pointer: at + "/0", Match: false}, {Pointer: at + "/1", Match: true}}
		if !reflect.DeepEqual(r.Candidates[1].Evaluation.Checks, want) || !slices.Equal(r.Candidates[1].Violation.AllowedBy, []string{stmt}) {
			t.Errorf("later alternative evidence = %+v", r.Candidates[1])
		}
		if first == "" {
			first = stdout
		} else if stdout != first {
			t.Fatal("object key order changed complete output")
		}
	}
	data := `[{"providerArn":"` + p + `","aud":"sts.amazonaws.com","sub":"` + release + `"},{"providerArn":"` + p + `","aud":"sts.amazonaws.com","sub":"` + s + `"}]`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	args := checkArgs("prod-main-release.json", "prod-main.json", "prod-and-experimental.json")
	args[6] = path
	stdout, stderr, code := ghostid(t, args...)
	if code != 1 || stderr != "" {
		t.Fatalf("exit = %d, stderr %q", code, stderr)
	}
	r := parseCheckOutput(t, stdout)
	if r.Status != "violations_found" || r.Counts != (countsOutput{Checked: 2, ApprovedAccess: 1, Violations: 1}) || r.Candidates[0].Pointer != "/0" || r.Candidates[0].Identity.Sub != release || r.Candidates[0].Status != "violation" || r.Candidates[1].Pointer != "/1" || r.Candidates[1].Identity.Sub != s || r.Candidates[1].Status != "approved_access" {
		t.Errorf("permuted report = %+v", r)
	}
}

type failedWriter struct{}

func (failedWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestOutputFailure(t *testing.T) {
	for _, args := range [][]string{checkArgs("prod-main.json", "prod-main.json", "prod-and-experimental.json"), {"eval", "--policy", prodPolicy, "--identity", prodIdentity}} {
		var stderr bytes.Buffer
		if code := run(args, failedWriter{}, &stderr); code != 3 || !strings.Contains(stderr.String(), "write result") {
			t.Errorf("exit = %d, stderr %q", code, stderr.String())
		}
	}
}
