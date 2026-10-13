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
		{"later statement", "prod-or-experimental.json", "experimental-main.json", "matches_trust", "", nil, []statementOutput{{"/Statement/0", false, expectedChecks("/Statement/0", true, true, false)}, {"/Statement/1", true, expectedChecks("/Statement/1", true, true, true)}}, nil},
		{"first statement", "prod-or-experimental.json", "prod-main.json", "matches_trust", "", nil, []statementOutput{{"/Statement/0", true, expectedChecks("/Statement/0", true, true, true)}, {"/Statement/1", false, expectedChecks("/Statement/1", true, true, false)}}, nil},
		{"cross-statement mixture", "cross-statement-audiences.json", "experimental-main.json", "does_not_match_trust", "", nil, []statementOutput{{"/Statement/0", false, expectedChecks("/Statement/0", true, true, false)}, {"/Statement/1", false, expectedChecks("/Statement/1", true, false, true)}}, nil},
		{"deny later", "allow-plus-deny.json", "prod-main.json", "indeterminate", "", nil, nil, []string{"/Statement/1/Effect"}},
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
