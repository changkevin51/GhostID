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
type output struct {
	Decision  string `json:"decision"`
	Scope     string `json:"scope"`
	Statement string `json:"statement"`
	Reason    string `json:"reason"`
	Checks    []struct {
		Field   string `json:"field"`
		Pointer string `json:"pointer"`
		Match   bool   `json:"match"`
	} `json:"checks"`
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
)

var (
	prodPolicy       = fixture("policies", "prod-main.json")
	stringLikePolicy = fixture("policies", "org-wildcard-stringlike.json")
	malformedPolicy  = fixture("policies", "malformed.json")
	prodIdentity     = fixture("identities", "prod-main.json")
	expIdentity      = fixture("identities", "experimental-main.json")
	noSubIdentity    = fixture("identities", "missing-sub.json")
)

func TestSupportedEvaluations(t *testing.T) {
	tests := []struct {
		name     string
		identity string
		decision string
		mismatch []string
	}{
		{"match", prodIdentity, "matches_trust", nil},
		{"different repository", expIdentity, "does_not_match_trust", []string{"sub"}},
	}
	wantPointers := []string{stmt + "/Principal/Federated", se + "token.actions.githubusercontent.com:aud", se + "token.actions.githubusercontent.com:sub"}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout, stderr, code := ghostid(t, "eval", "--policy", prodPolicy, "--identity", tt.identity)
			if code != 0 || stderr != "" {
				t.Fatalf("exit = %d, stderr = %q", code, stderr)
			}
			o := parseOutput(t, stdout)
			if o.Decision != tt.decision || o.Statement != stmt || o.Unsupported != nil {
				t.Errorf("decision/statement/unsupported = %q/%q/%v", o.Decision, o.Statement, o.Unsupported)
			}
			var pointers, mismatch []string
			for _, c := range o.Checks {
				pointers = append(pointers, c.Pointer)
				if !c.Match {
					mismatch = append(mismatch, c.Field)
				}
			}
			if !slices.Equal(pointers, wantPointers) || !slices.Equal(mismatch, tt.mismatch) {
				t.Errorf("check pointers = %q, mismatched = %q", pointers, mismatch)
			}
		})
	}
}

func TestIndeterminateExitCode(t *testing.T) {
	stdout, stderr, code := ghostid(t, "eval", "--policy", stringLikePolicy, "--identity", prodIdentity)
	if code != 2 || stderr != "" {
		t.Fatalf("exit = %d, stderr = %q", code, stderr)
	}
	o := parseOutput(t, stdout)
	var pointers []string
	for _, u := range o.Unsupported {
		pointers = append(pointers, u.Pointer)
	}
	want := []string{se + "token.actions.githubusercontent.com:sub", stmt + "/Condition/StringLike"}
	if o.Decision != "indeterminate" || o.Checks != nil || !slices.Equal(pointers, want) {
		t.Errorf("decision = %q, checks = %v, unsupported pointers = %q", o.Decision, o.Checks, pointers)
	}
}

func TestErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"malformed policy", []string{"eval", "--policy", malformedPolicy, "--identity", prodIdentity}},
		{"identity missing sub", []string{"eval", "--policy", prodPolicy, "--identity", noSubIdentity}},
		{"error wins over indeterminate", []string{"eval", "--policy", stringLikePolicy, "--identity", noSubIdentity}},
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
	first, _, _ := ghostid(t, "eval", "--policy", prodPolicy, "--identity", prodIdentity)
	second, _, _ := ghostid(t, "eval", "--policy", prodPolicy, "--identity", prodIdentity)
	if first == "" || first != second {
		t.Errorf("outputs differ:\n%s\n%s", first, second)
	}
}
