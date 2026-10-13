package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
)

var bin string

// TestMain builds the real executable so exit codes are observed directly
// rather than through `go run`.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "ghostid-cli")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	bin = filepath.Join(dir, "ghostid")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build ghostid: %v\n%s", err, out)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func ghostid(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	var exitErr *exec.ExitError
	switch {
	case errors.As(err, &exitErr):
		code = exitErr.ExitCode()
	case err != nil:
		t.Fatalf("run ghostid: %v", err)
	}
	return out.String(), errOut.String(), code
}

func fixture(dir, name string) string {
	return filepath.Join("..", "..", "testdata", dir, name)
}

// output mirrors the documented stdout schema independently of the
// implementation's types.
type alternativeOutput struct {
	Pointer string `json:"pointer"`
	Match   bool   `json:"match"`
}

type checkOutput struct {
	Field        string              `json:"field"`
	Operator     string              `json:"operator"`
	Pointer      string              `json:"pointer"`
	Match        bool                `json:"match"`
	Alternatives []alternativeOutput `json:"alternatives"`
}

type statementOutput struct {
	Statement string        `json:"statement"`
	Effect    string        `json:"effect"`
	Match     bool          `json:"match"`
	Checks    []checkOutput `json:"checks"`
}

type output struct {
	Decision    string            `json:"decision"`
	Scope       string            `json:"scope"`
	Statement   string            `json:"statement"`
	Reason      string            `json:"reason"`
	Checks      []checkOutput     `json:"checks"`
	Statements  []statementOutput `json:"statements"`
	Unsupported []struct {
		Pointer string `json:"pointer"`
		Reason  string `json:"reason"`
	} `json:"unsupported"`
	Resolution string   `json:"resolution"`
	Effect     string   `json:"effect"`
	DeniedBy   []string `json:"denied_by"`
}

func parseOutput(t *testing.T, stdout string) output {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(stdout))
	dec.DisallowUnknownFields()
	var o output
	if err := dec.Decode(&o); err != nil {
		t.Fatalf("stdout is not the documented JSON: %v\n%s", err, stdout)
	}
	if _, err := dec.Token(); err != io.EOF {
		t.Fatalf("stdout has data after the JSON value:\n%s", stdout)
	}
	if o.Scope != "supplied_identity" || o.Reason == "" {
		t.Errorf("scope = %q, reason = %q", o.Scope, o.Reason)
	}
	var wire map[string]json.RawMessage
	if err := json.Unmarshal([]byte(stdout), &wire); err != nil {
		t.Fatal(err)
	}
	if o.Decision == "indeterminate" {
		for _, field := range []string{"resolution", "effect", "denied_by", "checks", "statements"} {
			if _, present := wire[field]; present {
				t.Errorf("indeterminate contains %s", field)
			}
		}
	} else {
		if o.Resolution != "allow_match" && o.Resolution != "explicit_deny" && o.Resolution != "no_allow_match" {
			t.Errorf("resolution = %q", o.Resolution)
		}
		if (o.Checks != nil) == (o.Statements != nil) {
			t.Error("flat and grouped evidence must be mutually exclusive")
		}
		for field, want := range map[string]bool{"resolution": true, "effect": o.Checks != nil, "denied_by": o.Resolution == "explicit_deny"} {
			if _, present := wire[field]; present != want {
				t.Errorf("field %s present = %v, want %v", field, present, want)
			}
		}
	}
	return o
}

const (
	stmt = "/Statement/0"
	se   = stmt + "/Condition/StringEquals/"
	sl   = stmt + "/Condition/StringLike/"
)

var (
	prodPolicy          = fixture("policies", "prod-main.json")
	stringLikePolicy    = fixture("policies", "org-wildcard-stringlike.json")
	prodLikePolicy      = fixture("policies", "prod-any-branch-stringlike.json")
	stringNotLikePolicy = fixture("policies", "stringnotlike.json")
	malformedPolicy     = fixture("policies", "malformed.json")
	prodIdentity        = fixture("identities", "prod-main.json")
	expIdentity         = fixture("identities", "experimental-main.json")
	noSubIdentity       = fixture("identities", "missing-sub.json")
	unicodeIdentity     = fixture("identities", "prod-unicode-branch.json")
)

func TestSupportedEvaluations(t *testing.T) {
	tests := []struct {
		name      string
		policy    string
		identity  string
		decision  string
		mismatch  []string
		pointers  []string
		operators []string
	}{
		{"match", prodPolicy, prodIdentity, "matches_trust", nil,
			[]string{stmt + "/Principal/Federated", se + "token.actions.githubusercontent.com:aud", se + "token.actions.githubusercontent.com:sub"}, []string{"", "StringEquals", "StringEquals"}},
		{"different repository", prodPolicy, expIdentity, "does_not_match_trust", []string{"sub"},
			[]string{stmt + "/Principal/Federated", se + "token.actions.githubusercontent.com:aud", se + "token.actions.githubusercontent.com:sub"}, []string{"", "StringEquals", "StringEquals"}},
		{"org wildcard admits experimental", stringLikePolicy, expIdentity, "matches_trust", nil,
			[]string{stmt + "/Principal/Federated", se + "token.actions.githubusercontent.com:aud", sl + "token.actions.githubusercontent.com:sub"}, []string{"", "StringEquals", "StringLike"}},
		{"production wildcard rejects experimental", prodLikePolicy, expIdentity, "does_not_match_trust", []string{"sub"},
			[]string{stmt + "/Principal/Federated", se + "token.actions.githubusercontent.com:aud", sl + "token.actions.githubusercontent.com:sub"}, []string{"", "StringEquals", "StringLike"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout, stderr, code := ghostid(t, "eval", "--policy", tt.policy, "--identity", tt.identity)
			if code != 0 || stderr != "" {
				t.Fatalf("exit = %d, stderr = %q", code, stderr)
			}
			o := parseOutput(t, stdout)
			wantResolution := "no_allow_match"
			if tt.decision == "matches_trust" {
				wantResolution = "allow_match"
			}
			if o.Resolution != wantResolution || o.Effect != "Allow" || o.DeniedBy != nil {
				t.Errorf("resolution/effect/denied_by = %q/%q/%q", o.Resolution, o.Effect, o.DeniedBy)
			}
			if o.Decision != tt.decision || o.Statement != stmt || o.Statements != nil || o.Unsupported != nil {
				t.Errorf("decision/statement/unsupported = %q/%q/%v", o.Decision, o.Statement, o.Unsupported)
			}
			var pointers, operators, fields, mismatch []string
			for _, c := range o.Checks {
				pointers = append(pointers, c.Pointer)
				operators = append(operators, c.Operator)
				fields = append(fields, c.Field)
				if !c.Match {
					mismatch = append(mismatch, c.Field)
				}
			}
			if !slices.Equal(pointers, tt.pointers) || !slices.Equal(operators, tt.operators) ||
				!slices.Equal(fields, []string{"providerArn", "aud", "sub"}) || !slices.Equal(mismatch, tt.mismatch) {
				t.Errorf("check pointers = %q, operators = %q, fields = %q, mismatched = %q", pointers, operators, fields, mismatch)
			}
			var wire struct {
				Checks []map[string]json.RawMessage `json:"checks"`
			}
			if err := json.Unmarshal([]byte(stdout), &wire); err != nil {
				t.Fatal(err)
			}
			if len(wire.Checks) == 0 {
				t.Fatal("missing checks")
			}
			if _, exists := wire.Checks[0]["operator"]; exists {
				t.Error("providerArn check must omit operator")
			}
		})
	}
}

func TestIndeterminateExitCode(t *testing.T) {
	tests := []struct {
		name, policy, identity string
		pointers               []string
	}{
		{"unsupported operator", stringNotLikePolicy, expIdentity, []string{stmt + "/Condition/StringNotLike"}},
		{"Unicode wildcard context", prodLikePolicy, unicodeIdentity, []string{sl + "token.actions.githubusercontent.com:sub"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout, stderr, code := ghostid(t, "eval", "--policy", tt.policy, "--identity", tt.identity)
			if code != 2 || stderr != "" {
				t.Fatalf("exit = %d, stderr = %q", code, stderr)
			}
			o := parseOutput(t, stdout)
			var pointers []string
			for _, u := range o.Unsupported {
				pointers = append(pointers, u.Pointer)
			}
			if o.Decision != "indeterminate" || o.Statement != stmt || o.Checks != nil || o.Statements != nil || !slices.Equal(pointers, tt.pointers) {
				t.Errorf("decision = %q, checks = %v, unsupported pointers = %q", o.Decision, o.Checks, pointers)
			}
		})
	}
}

func TestErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"malformed policy", []string{"eval", "--policy", malformedPolicy, "--identity", prodIdentity}},
		{"malformed later value", []string{"eval", "--policy", fixture("policies", "matching-plus-invalid-value.json"), "--identity", prodIdentity}},
		{"malformed later statement", []string{"eval", "--policy", fixture("policies", "matching-plus-invalid-statement.json"), "--identity", prodIdentity}},
		{"identity missing sub", []string{"eval", "--policy", prodPolicy, "--identity", noSubIdentity}},
		{"error wins over indeterminate", []string{"eval", "--policy", stringNotLikePolicy, "--identity", noSubIdentity}},
		{"identity flag missing", []string{"eval", "--policy", prodPolicy}},
		{"policy flag missing", []string{"eval", "--identity", prodIdentity}},
		{"policy file missing", []string{"eval", "--policy", fixture("policies", "does-not-exist.json"), "--identity", prodIdentity}},
		{"no arguments", nil},
		{"unknown command", []string{"frobnicate"}},
		{"unknown flag", []string{"eval", "--bogus", "x"}},
		{"extra argument", []string{"eval", "--policy", prodPolicy, "--identity", prodIdentity, "extra"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout, stderr, code := ghostid(t, tt.args...)
			if code != 3 || stdout != "" || stderr == "" {
				t.Errorf("exit = %d, stdout = %q, stderr = %q", code, stdout, stderr)
			}
		})
	}
}

func TestHelp(t *testing.T) {
	stdout, stderr, code := ghostid(t, "eval", "-h")
	if code != 0 || stdout != "" || !strings.Contains(stderr, "usage:") {
		t.Errorf("exit = %d, stdout = %q, stderr = %q", code, stdout, stderr)
	}
}

func TestRepeatedRunsIdentical(t *testing.T) {
	first, firstErr, firstCode := ghostid(t, "eval", "--policy", stringLikePolicy, "--identity", expIdentity)
	second, secondErr, secondCode := ghostid(t, "eval", "--policy", stringLikePolicy, "--identity", expIdentity)
	if firstCode != 0 || secondCode != 0 || firstErr != "" || secondErr != "" || first == "" || first != second {
		t.Errorf("outputs differ:\n%s\n%s", first, second)
	}
}

func expectedChecks(base string, provider, aud, sub bool) []checkOutput {
	return []checkOutput{
		{Field: "providerArn", Pointer: base + "/Principal/Federated", Match: provider},
		{Field: "aud", Operator: "StringEquals", Pointer: base + "/Condition/StringEquals/token.actions.githubusercontent.com:aud", Match: aud},
		{Field: "sub", Operator: "StringEquals", Pointer: base + "/Condition/StringEquals/token.actions.githubusercontent.com:sub", Match: sub},
	}
}

func TestBlock3Evaluations(t *testing.T) {
	const subAt = se + "token.actions.githubusercontent.com:sub"
	first, later, none := expectedChecks(stmt, true, true, true), expectedChecks(stmt, true, true, true), expectedChecks(stmt, true, true, false)
	first[2].Alternatives = []alternativeOutput{{subAt + "/0", true}, {subAt + "/1", false}}
	later[2].Alternatives = []alternativeOutput{{subAt + "/0", false}, {subAt + "/1", true}}
	none[2].Alternatives = []alternativeOutput{{subAt + "/0", false}, {subAt + "/1", false}}
	normalized := []checkOutput{
		{Field: "providerArn", Pointer: "/Statement/Principal/Federated/0", Match: true},
		{Field: "aud", Operator: "StringEquals", Pointer: "/Statement/Condition/StringEquals/token.actions.githubusercontent.com:aud", Match: true, Alternatives: []alternativeOutput{{"/Statement/Condition/StringEquals/token.actions.githubusercontent.com:aud/0", true}}},
		{Field: "sub", Operator: "StringEquals", Pointer: "/Statement/Condition/StringEquals/token.actions.githubusercontent.com:sub", Match: true, Alternatives: []alternativeOutput{{"/Statement/Condition/StringEquals/token.actions.githubusercontent.com:sub/0", true}}},
	}
	tests := []struct {
		name, policy, identity, decision, statement string
		checks                                      []checkOutput
		groups                                      []statementOutput
		issues                                      []string
	}{
		{"first value", "prod-main-release.json", "prod-main.json", "matches_trust", stmt, first, nil, nil},
		{"later value", "prod-main-release.json", "prod-release.json", "matches_trust", stmt, later, nil, nil},
		{"no value", "prod-main-release.json", "prod-feature.json", "does_not_match_trust", stmt, none, nil, nil},
		{"later statement", "prod-or-experimental.json", "experimental-main.json", "matches_trust", "", nil, []statementOutput{{Statement: "/Statement/0", Effect: "Allow", Match: false, Checks: expectedChecks("/Statement/0", true, true, false)}, {Statement: "/Statement/1", Effect: "Allow", Match: true, Checks: expectedChecks("/Statement/1", true, true, true)}}, nil},
		{"first statement", "prod-or-experimental.json", "prod-main.json", "matches_trust", "", nil, []statementOutput{{Statement: "/Statement/0", Effect: "Allow", Match: true, Checks: expectedChecks("/Statement/0", true, true, true)}, {Statement: "/Statement/1", Effect: "Allow", Match: false, Checks: expectedChecks("/Statement/1", true, true, false)}}, nil},
		{"cross-statement mixture", "cross-statement-audiences.json", "experimental-main.json", "does_not_match_trust", "", nil, []statementOutput{{Statement: "/Statement/0", Effect: "Allow", Match: false, Checks: expectedChecks("/Statement/0", true, true, false)}, {Statement: "/Statement/1", Effect: "Allow", Match: false, Checks: expectedChecks("/Statement/1", true, false, true)}}, nil},
		{"unsupported later", "allow-plus-unsupported.json", "prod-main.json", "indeterminate", "", nil, nil, []string{"/Statement/1/Condition/StringNotLike"}},
		{"normalized single", "normalized-single.json", "prod-main.json", "matches_trust", "/Statement", normalized, nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := []string{"eval", "--policy", fixture("policies", tt.policy), "--identity", fixture("identities", tt.identity)}
			stdout, stderr, code := ghostid(t, args...)
			wantCode := 0
			if tt.decision == "indeterminate" {
				wantCode = 2
			}
			if code != wantCode || stderr != "" {
				t.Fatalf("exit = %d, stderr = %q", code, stderr)
			}
			o := parseOutput(t, stdout)
			if o.Decision != tt.decision || o.Statement != tt.statement || !reflect.DeepEqual(o.Checks, tt.checks) || !reflect.DeepEqual(o.Statements, tt.groups) {
				t.Errorf("output = %+v, want %s, checks %+v, groups %+v", o, tt.decision, tt.checks, tt.groups)
			}
			wantResolution, wantEffect := "", ""
			if tt.decision != "indeterminate" {
				wantResolution = "no_allow_match"
				if tt.decision == "matches_trust" {
					wantResolution = "allow_match"
				}
				if tt.statement != "" {
					wantEffect = "Allow"
				}
			}
			if o.Resolution != wantResolution || o.Effect != wantEffect || o.DeniedBy != nil {
				t.Errorf("resolution/effect/denied_by = %q/%q/%q", o.Resolution, o.Effect, o.DeniedBy)
			}
			var issues []string
			for _, issue := range o.Unsupported {
				issues = append(issues, issue.Pointer)
				if issue.Reason == "" {
					t.Error("missing issue reason")
				}
			}
			if !slices.Equal(issues, tt.issues) {
				t.Errorf("issues = %q, want %q", issues, tt.issues)
			}
			var wire map[string]json.RawMessage
			if err := json.Unmarshal([]byte(stdout), &wire); err != nil {
				t.Fatal(err)
			}
			for field, want := range map[string]bool{"statement": tt.statement != "", "checks": tt.checks != nil, "statements": tt.groups != nil, "unsupported": tt.issues != nil} {
				if _, present := wire[field]; present != want {
					t.Errorf("field %s present = %v, want %v", field, present, want)
				}
			}
			second, secondErr, secondCode := ghostid(t, args...)
			if second != stdout || secondErr != "" || secondCode != wantCode {
				t.Error("repeated output changed")
			}
		})
	}
}

func TestBlock4Evaluations(t *testing.T) {
	const s0, s1 = "/Statement/0", "/Statement/1"
	allowChecks := func(base string, sub bool) []checkOutput {
		checks := expectedChecks(base, true, true, sub)
		checks[2].Operator = "StringLike"
		checks[2].Pointer = base + "/Condition/StringLike/token.actions.githubusercontent.com:sub"
		return checks
	}
	tests := []struct {
		name, policy, identity, decision, resolution, effect, statement string
		denied                                                          []string
		checks                                                          []checkOutput
		groups                                                          []statementOutput
		issues                                                          []string
	}{
		{"experimental denied", "org-main-except-experimental.json", "experimental-main.json", "does_not_match_trust", "explicit_deny", "", "", []string{s1}, nil, []statementOutput{
			{Statement: s0, Effect: "Allow", Match: true, Checks: allowChecks(s0, true)}, {Statement: s1, Effect: "Deny", Match: true, Checks: expectedChecks(s1, true, true, true)}}, nil},
		{"production admitted", "org-main-except-experimental.json", "prod-main.json", "matches_trust", "allow_match", "", "", nil, nil, []statementOutput{
			{Statement: s0, Effect: "Allow", Match: true, Checks: allowChecks(s0, true)}, {Statement: s1, Effect: "Deny", Match: false, Checks: expectedChecks(s1, true, true, false)}}, nil},
		{"experimental reversed", "org-main-except-experimental-reversed.json", "experimental-main.json", "does_not_match_trust", "explicit_deny", "", "", []string{s0}, nil, []statementOutput{
			{Statement: s0, Effect: "Deny", Match: true, Checks: expectedChecks(s0, true, true, true)}, {Statement: s1, Effect: "Allow", Match: true, Checks: allowChecks(s1, true)}}, nil},
		{"production reversed", "org-main-except-experimental-reversed.json", "prod-main.json", "matches_trust", "allow_match", "", "", nil, nil, []statementOutput{
			{Statement: s0, Effect: "Deny", Match: false, Checks: expectedChecks(s0, true, true, false)}, {Statement: s1, Effect: "Allow", Match: true, Checks: allowChecks(s1, true)}}, nil},
		{"unrelated organization", "org-main-except-experimental.json", "other-org-main.json", "does_not_match_trust", "no_allow_match", "", "", nil, nil, []statementOutput{
			{Statement: s0, Effect: "Allow", Match: false, Checks: allowChecks(s0, false)}, {Statement: s1, Effect: "Deny", Match: false, Checks: expectedChecks(s1, true, true, false)}}, nil},
		{"single deny matches", "deny-experimental.json", "experimental-main.json", "does_not_match_trust", "explicit_deny", "Deny", "/Statement", []string{"/Statement"}, expectedChecks("/Statement", true, true, true), nil, nil},
		{"single deny misses", "deny-experimental.json", "prod-main.json", "does_not_match_trust", "no_allow_match", "Deny", "/Statement", nil, expectedChecks("/Statement", true, true, false), nil, nil},
		{"Block 3 deny fixture", "allow-plus-deny.json", "prod-main.json", "does_not_match_trust", "explicit_deny", "", "", []string{s1}, nil, []statementOutput{
			{Statement: s0, Effect: "Allow", Match: true, Checks: expectedChecks(s0, true, true, true)}, {Statement: s1, Effect: "Deny", Match: true, Checks: expectedChecks(s1, true, true, true)}}, nil},
		{"allow plus unsupported deny", "org-main-except-experimental-unsupported.json", "experimental-main.json", "indeterminate", "", "", "", nil, nil, nil, []string{s1 + "/Condition/StringNotLike"}},
		{"deny plus unsupported", "deny-plus-unsupported.json", "experimental-main.json", "indeterminate", "", "", "", nil, nil, nil, []string{s1 + "/Condition/StringNotLike"}},
		{"mixed Unicode context", "org-main-except-experimental.json", "prod-unicode-branch.json", "indeterminate", "", "", "", nil, nil, nil, []string{s0 + "/Condition/StringLike/token.actions.githubusercontent.com:sub"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := []string{"eval", "--policy", fixture("policies", tt.policy), "--identity", fixture("identities", tt.identity)}
			stdout, stderr, code := ghostid(t, args...)
			wantCode := 0
			if tt.decision == "indeterminate" {
				wantCode = 2
			}
			if code != wantCode || stderr != "" {
				t.Fatalf("exit = %d, stderr = %q", code, stderr)
			}
			o := parseOutput(t, stdout)
			if o.Decision != tt.decision || o.Resolution != tt.resolution || o.Effect != tt.effect || !reflect.DeepEqual(o.DeniedBy, tt.denied) {
				t.Errorf("decision/resolution = %s/%s, effect = %q, denied_by = %q; want %s/%s, %q, %q", o.Decision, o.Resolution, o.Effect, o.DeniedBy, tt.decision, tt.resolution, tt.effect, tt.denied)
			}
			if o.Statement != tt.statement || !reflect.DeepEqual(o.Checks, tt.checks) || !reflect.DeepEqual(o.Statements, tt.groups) {
				t.Errorf("evidence = %+v, want checks %+v, groups %+v", o, tt.checks, tt.groups)
			}
			var issues []string
			for _, issue := range o.Unsupported {
				issues = append(issues, issue.Pointer)
				if issue.Reason == "" {
					t.Error("empty issue reason")
				}
			}
			if !slices.Equal(issues, tt.issues) {
				t.Errorf("issues = %q, want %q", issues, tt.issues)
			}
			for i := 0; i < 2; i++ {
				second, secondErr, secondCode := ghostid(t, args...)
				if second != stdout || secondErr != "" || secondCode != wantCode {
					t.Error("repeated output changed")
				}
			}
		})
	}
}

func TestEveryResponsibleDeny(t *testing.T) {
	const prefix = `{"Effect":"Deny","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:sub":`
	matching := prefix + `"repo:ghostid-lab/experimental:ref:refs/heads/main"}}}`
	missing := prefix + `"repo:ghostid-lab/production-deploy:ref:refs/heads/main"}}}`
	items := make([]string, 12)
	for i := range items {
		items[i] = missing
	}
	items[2], items[10] = matching, matching
	path := filepath.Join(t.TempDir(), "denies.json")
	if err := os.WriteFile(path, []byte(`{"Version":"2012-10-17","Statement":[`+strings.Join(items, ",")+`]}`), 0600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := ghostid(t, "eval", "--policy", path, "--identity", expIdentity)
	if code != 0 || stderr != "" {
		t.Fatalf("exit = %d, stderr = %q", code, stderr)
	}
	o := parseOutput(t, stdout)
	if o.Decision != "does_not_match_trust" || o.Resolution != "explicit_deny" || o.Effect != "" || !reflect.DeepEqual(o.DeniedBy, []string{"/Statement/2", "/Statement/10"}) {
		t.Fatalf("resolution = %+v", o)
	}
	pointers := []string{"/Statement/0", "/Statement/1", "/Statement/2", "/Statement/3", "/Statement/4", "/Statement/5", "/Statement/6", "/Statement/7", "/Statement/8", "/Statement/9", "/Statement/10", "/Statement/11"}
	matches := []bool{false, false, true, false, false, false, false, false, false, false, true, false}
	if o.Statement != "" || o.Checks != nil || o.Unsupported != nil || len(o.Statements) != 12 {
		t.Fatalf("evidence = %+v", o)
	}
	for i, group := range o.Statements {
		want := statementOutput{Statement: pointers[i], Effect: "Deny", Match: matches[i], Checks: expectedChecks(pointers[i], true, true, matches[i])}
		if !reflect.DeepEqual(group, want) {
			t.Errorf("group %d = %+v, want %+v", i, group, want)
		}
	}
}
