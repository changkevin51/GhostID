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
	"strings"
	"testing"
)

var collectorBin, awsBin, coreBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "ghostid-aws-cli-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "test workspace")
		os.Exit(1)
	}
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	collectorBin, awsBin, coreBin = filepath.Join(dir, "ghostid-aws"+suffix), filepath.Join(dir, "aws fixture"+suffix), filepath.Join(dir, "ghostid"+suffix)
	for _, build := range []struct{ out, target string }{{collectorBin, "."}, {awsBin, "../../internal/awscollect/testdata/cli.go"}, {coreBin, "../ghostid"}} {
		if b, err := exec.Command("go", "build", "-o", build.out, build.target).CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "build: %v %s", err, b)
			os.RemoveAll(dir)
			os.Exit(1)
		}
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func invoke(t *testing.T, binary string, args ...string) ([]byte, []byte, int) {
	t.Helper()
	cmd := exec.Command(binary, args...)
	var out, errs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errs
	err := cmd.Run()
	code := 0
	var native *exec.ExitError
	if errors.As(err, &native) {
		code = native.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return out.Bytes(), errs.Bytes(), code
}

const arn = "arn:aws:iam::123456789012:role/team/deployer"
const provider = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
const policyFile = "roles/8416e375d2b9e934f5b0c1f0201338bf382bb5da6e292556700db2becf6b299d/trust-policy.json"

type fixtureReply struct {
	Operation string `json:"operation"`
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	Exit      int    `json:"exit"`
}

func callerReply() fixtureReply {
	return fixtureReply{Operation: "sts:get-caller-identity", Stdout: `{"Account":"123456789012","Arn":"arn:aws:sts::123456789012:assumed-role/reader/session","UserId":"AROAREADER123456789:session"}`}
}

func fixture(t *testing.T, policy []byte, providerError bool) ([]string, string, string) {
	t.Helper()
	dir := t.TempDir()
	out := filepath.Join(dir, "collection with spaces")
	response := filepath.Join(dir, "responses.json")
	replies := []fixtureReply{{Operation: "--version", Stdout: "aws-cli/2.37.12 synthetic\n"}, callerReply(), {Operation: "iam:get-role", Stdout: fmt.Sprintf(`{"Role":{"Arn":%q,"RoleName":"deployer","Path":"/team/","RoleId":"AROASYNTHETIC123456789","AssumeRolePolicyDocument":%s,"MaxSessionDuration":14400,"Tags":[]}}`, arn, policy)}, {Operation: "iam:get-open-id-connect-provider", Stdout: `{"Url":"token.actions.githubusercontent.com","ClientIDList":["sts.amazonaws.com","additional"],"ThumbprintList":[]}`}, callerReply()}
	if providerError {
		replies[3] = fixtureReply{Operation: "iam:get-open-id-connect-provider", Exit: 254, Stderr: `{"Code":"AccessDenied","Message":"SECRET_SENTINEL"}`}
	}
	b, _ := json.Marshal(replies)
	if os.WriteFile(response, b, 0600) != nil {
		t.Fatal("fixture write")
	}
	t.Setenv("GHOSTID_AWS_FIXTURE", response)
	args := []string{"collect", "--aws", awsBin, "--profile", "read only", "--account-id", "123456789012", "--region", "us-east-1", "--role", arn, "--out", out}
	return args, out, response
}

type identityOutput struct {
	Provider string `json:"providerArn"`
	Audience string `json:"aud"`
	Subject  string `json:"sub"`
}
type policyOutput struct {
	Decision    string          `json:"decision"`
	Scope       string          `json:"scope"`
	Statement   string          `json:"statement"`
	Reason      string          `json:"reason"`
	Checks      json.RawMessage `json:"checks"`
	Statements  json.RawMessage `json:"statements"`
	Unsupported json.RawMessage `json:"unsupported"`
	Resolution  string          `json:"resolution"`
	Effect      string          `json:"effect"`
	DeniedBy    []string        `json:"denied_by"`
}
type candidateOutput struct {
	Pointer    string          `json:"pointer"`
	Identity   identityOutput  `json:"identity"`
	Approved   bool            `json:"approved"`
	Status     string          `json:"status"`
	Evaluation policyOutput    `json:"evaluation"`
	Violation  json.RawMessage `json:"violation"`
}
type checkCounts struct {
	Checked       int `json:"checked"`
	Approved      int `json:"approved_access"`
	Violations    int `json:"violations"`
	NotAdmitted   int `json:"not_admitted"`
	Indeterminate int `json:"indeterminate"`
}
type checkOutput struct {
	Status     string            `json:"status"`
	Scope      string            `json:"scope"`
	Role       string            `json:"roleArn"`
	Counts     checkCounts       `json:"counts"`
	Candidates []candidateOutput `json:"candidates"`
}
type diffCounts struct {
	Compared      int `json:"compared"`
	Added         int `json:"access_added"`
	Removed       int `json:"access_removed"`
	Admitted      int `json:"unchanged_admitted"`
	NotAdmitted   int `json:"unchanged_not_admitted"`
	Indeterminate int `json:"indeterminate"`
	New           int `json:"new_violations"`
	Resolved      int `json:"resolved_violations"`
	Persistent    int `json:"persistent_violations"`
	NoViolation   int `json:"no_violation"`
}
type changeOutput struct {
	Pointer   string         `json:"pointer"`
	Identity  identityOutput `json:"identity"`
	Approved  bool           `json:"approved"`
	Access    string         `json:"access_change"`
	Violation string         `json:"violation_change"`
}
type diffOutput struct {
	Version int             `json:"version"`
	Status  string          `json:"status"`
	Scope   string          `json:"scope"`
	Role    string          `json:"roleArn"`
	Sources json.RawMessage `json:"sources"`
	Counts  diffCounts      `json:"counts"`
	Before  checkOutput     `json:"before"`
	After   checkOutput     `json:"after"`
	Changes []changeOutput  `json:"changes"`
}

func decode(t *testing.T, b []byte, v any) {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		t.Fatal(err)
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		t.Fatal("more than one JSON document")
	}
}

type collectionOutput struct {
	Version        int             `json:"version"`
	Status         string          `json:"status"`
	Exit           int             `json:"exit_code"`
	Analysis       bool            `json:"analysis_performed"`
	Account        json.RawMessage `json:"account"`
	Region         string          `json:"region"`
	Authentication json.RawMessage `json:"authentication"`
	Tools          json.RawMessage `json:"tools"`
	Selection      json.RawMessage `json:"selection"`
	ProviderScope  string          `json:"provider_scope"`
	Started        string          `json:"started_at"`
	Finished       string          `json:"finished_at"`
	Limits         json.RawMessage `json:"limits"`
	Enumeration    json.RawMessage `json:"enumeration"`
	Counts         json.RawMessage `json:"counts"`
	Roles          []struct {
		ARN       string          `json:"arn"`
		Requested *string         `json:"requested_arn"`
		Listed    json.RawMessage `json:"listed"`
		Observed  json.RawMessage `json:"observed"`
		Status    string          `json:"status"`
		Policy    *struct {
			File           string `json:"file"`
			Hash           string `json:"sha256"`
			Representation string `json:"representation"`
			Captured       string `json:"captured_at"`
		} `json:"policy"`
		Scan json.RawMessage `json:"provider_scan"`
	} `json:"roles"`
	Providers  []json.RawMessage `json:"providers"`
	Operations []json.RawMessage `json:"operations"`
	Issues     []json.RawMessage `json:"issues"`
}

func collection(t *testing.T, out string) collectionOutput {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(out, "collection.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m collectionOutput
	decode(t, b, &m)
	var fields map[string]json.RawMessage
	json.Unmarshal(b, &fields)
	for _, key := range []string{"version", "status", "exit_code", "analysis_performed", "account", "region", "authentication", "tools", "selection", "provider_scope", "started_at", "finished_at", "limits", "enumeration", "counts", "roles", "providers", "operations", "issues"} {
		if _, exists := fields[key]; !exists {
			t.Fatalf("missing field %s", key)
		}
	}
	if strings.Contains(string(b), "SECRET_SENTINEL") || strings.Contains(string(b), "read only") {
		t.Fatal("private diagnostic/profile leaked")
	}
	return m
}

func TestCommandUsage(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"collect", "--help"}} {
		out, errs, code := invoke(t, collectorBin, args...)
		if code != 0 || len(out) != 0 || !strings.Contains(string(errs), "usage:") {
			t.Fatal("help")
		}
	}
	for _, args := range [][]string{nil, {"apply"}, {"collect"}, {"collect", "--token=SECRET_SENTINEL"}, {"collect", "--profile"}} {
		out, errs, code := invoke(t, collectorBin, args...)
		if code != 3 || len(out) != 0 || len(errs) == 0 || strings.Contains(string(errs), "SECRET_SENTINEL") {
			t.Fatal("usage diagnostic")
		}
	}
	for _, tail := range [][]string{{"--format", "json"}, {"--region", "us-west-2"}, {"--aws="}, {"--role", arn}, {"--path-prefix", "/"}, {"extra"}, {"--region"}} {
		base, out, response := fixture(t, []byte(`{}`), false)
		args := append(base, tail...)
		stdout, stderr, code := invoke(t, collectorBin, args...)
		if code != 3 || len(stdout) != 0 || len(stderr) == 0 {
			t.Fatalf("%v: %d %s", tail, code, stderr)
		}
		if _, err := os.Stat(response + ".log"); !os.IsNotExist(err) {
			t.Fatal("invalid flags reached CLI")
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Fatal("invalid flags created output")
		}
	}
}

func TestCollectorExits(t *testing.T) {
	p := []byte(fmt.Sprintf(`{"Statement":{"Principal":{"Federated":%q},"Unexpected":"preserved"}}`, provider))
	for _, partial := range []bool{false, true} {
		args, out, _ := fixture(t, p, partial)
		stdout, stderr, code := invoke(t, collectorBin, args...)
		want := 0
		if partial {
			want = 2
		}
		if code != want || len(stdout) != 0 || (want == 0 && len(stderr) != 0) || (want == 2 && len(stderr) == 0) {
			t.Fatalf("%d %s", code, stderr)
		}
		m := collection(t, out)
		if m.Exit != want || m.Analysis || len(m.Roles) != 1 || m.Roles[0].Policy.File != policyFile {
			t.Fatal("manifest")
		}
		b, _ := os.ReadFile(filepath.Join(out, filepath.FromSlash(policyFile)))
		if !strings.Contains(string(b), "Unexpected") {
			t.Fatal("unsupported policy filtered")
		}
	}
	args, out, response := fixture(t, p, false)
	var replies []fixtureReply
	b, _ := os.ReadFile(response)
	json.Unmarshal(b, &replies)
	replies[1].Stdout = `{"Account":"999999999999","Arn":"arn:aws:iam::999999999999:user/reader","UserId":"reader"}`
	b, _ = json.Marshal(replies)
	os.WriteFile(response, b, 0600)
	stdout, _, code := invoke(t, collectorBin, args...)
	m := collection(t, out)
	if code != 3 || len(stdout) != 0 || len(m.Roles) != 0 || string(m.Counts) != "null" {
		t.Fatal("wrong account")
	}
	state, _ := os.ReadFile(response + ".state")
	if string(state) != "2" {
		t.Fatal("IAM after wrong account")
	}
	missing := append([]string(nil), args...)
	for i, v := range missing {
		if v == "--aws" {
			missing[i+1] = filepath.Join(t.TempDir(), "missing")
		}
		if v == "--out" {
			missing[i+1] = filepath.Join(t.TempDir(), "out")
		}
	}
	stdout, stderr, code := invoke(t, collectorBin, missing...)
	if code != 3 || len(stdout) != 0 || !strings.Contains(string(stderr), "tool_unavailable") {
		t.Fatal("missing tool")
	}
}

func labInputs(t *testing.T, style string) (map[string][]byte, string, string, []string) {
	t.Helper()
	subjects := []string{"repo:ghostid-lab/production-deploy:ref:refs/heads/main", "repo:ghostid-lab/production-deploy:ref:refs/heads/feature/demo", "repo:ghostid-lab/production-deploy:ref:refs/tags/v1", "repo:ghostid-lab/production-deploy:environment:production", "repo:ghostid-lab/production-deploy:pull_request", "repo:ghostid-lab/experimental:ref:refs/heads/main"}
	pattern := "repo:ghostid-lab/*:ref:refs/heads/main"
	if style == "immutable" {
		subjects = []string{"repo:ghostid-lab@123456/production-deploy@456789:ref:refs/heads/main", "repo:ghostid-lab@123456/production-deploy@456789:ref:refs/heads/feature/demo", "repo:ghostid-lab@123456/production-deploy@456789:ref:refs/tags/v1", "repo:ghostid-lab@123456/production-deploy@456789:environment:production", "repo:ghostid-lab@123456/production-deploy@456789:pull_request", "repo:ghostid-lab@123456/experimental@987654:ref:refs/heads/main"}
		pattern = "repo:ghostid-lab@123456/*:ref:refs/heads/main"
	}
	exact := func(effect, sub string) string {
		return fmt.Sprintf(`{"Effect":%q,"Principal":{"Federated":%q},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:sub":%q}}}`, effect, provider, sub)
	}
	broad := fmt.Sprintf(`{"Effect":"Allow","Principal":{"Federated":%q},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"},"StringLike":{"token.actions.githubusercontent.com:sub":%q}}}`, provider, pattern)
	policies := map[string][]byte{"narrow": []byte(`{"Version":"2012-10-17","Statement":[` + exact("Allow", subjects[0]) + `]}`), "broad": []byte(`{"Version":"2012-10-17","Statement":[` + broad + `]}`), "corrected": []byte(`{"Version":"2012-10-17","Statement":[` + broad + `,` + exact("Deny", subjects[5]) + `]}`)}
	identities := []identityOutput{}
	for _, sub := range subjects {
		identities = append(identities, identityOutput{provider, "sts.amazonaws.com", sub})
	}
	b, _ := json.Marshal(identities)
	dir := t.TempDir()
	candidates := filepath.Join(dir, "candidates.json")
	contract := filepath.Join(dir, "contract.json")
	os.WriteFile(candidates, b, 0600)
	c, _ := json.Marshal(struct {
		Version  int              `json:"version"`
		Role     string           `json:"roleArn"`
		Approved []identityOutput `json:"approvedIdentities"`
	}{1, arn, identities[:1]})
	os.WriteFile(contract, c, 0600)
	return policies, contract, candidates, subjects
}

func TestOfflineConsumption(t *testing.T) {
	for _, style := range []string{"legacy", "immutable"} {
		t.Run(style, func(t *testing.T) {
			policies, contract, candidates, subjects := labInputs(t, style)
			paths := map[string]string{}
			for _, mode := range []string{"narrow", "broad", "corrected"} {
				args, out, _ := fixture(t, policies[mode], false)
				stdout, stderr, code := invoke(t, collectorBin, args...)
				if code != 0 || len(stdout) != 0 || len(stderr) != 0 {
					t.Fatal("collection", code, string(stderr))
				}
				m := collection(t, out)
				paths[mode] = filepath.Join(out, filepath.FromSlash(m.Roles[0].Policy.File))
				for _, format := range []string{"json", "text"} {
					stdout, stderr, code := invoke(t, coreBin, "check", "--policy", paths[mode], "--contract", contract, "--identities", candidates, "--role", arn, "--format", format)
					wantExit := 0
					wantCounts := checkCounts{6, 1, 0, 5, 0}
					if mode == "broad" {
						wantExit = 1
						wantCounts = checkCounts{6, 1, 1, 4, 0}
					}
					if code != wantExit || len(stderr) != 0 {
						t.Fatal("check exit", mode, code, string(stderr))
					}
					if format == "json" {
						var r checkOutput
						decode(t, stdout, &r)
						if r.Counts != wantCounts || r.Role != arn || r.Scope != "supplied_candidates" || len(r.Candidates) != 6 {
							t.Fatalf("check counts %+v", r)
						}
						for i, row := range r.Candidates {
							if row.Pointer != []string{"/0", "/1", "/2", "/3", "/4", "/5"}[i] || row.Identity != (identityOutput{provider, "sts.amazonaws.com", subjects[i]}) || row.Approved != (i == 0) {
								t.Fatal("tuple/pointer/approval")
							}
							wantStatus := "not_admitted"
							if i == 0 {
								wantStatus = "approved_access"
							}
							if mode == "broad" && i == 5 {
								wantStatus = "violation"
							}
							if row.Status != wantStatus {
								t.Fatal("row status", i, row.Status)
							}
						}
						if mode == "broad" {
							var v struct {
								Role     string   `json:"roleArn"`
								Contract string   `json:"contract_pointer"`
								Allowed  []string `json:"allowed_by"`
								Reason   string   `json:"reason"`
							}
							decode(t, r.Candidates[5].Violation, &v)
							if v.Contract != "/approvedIdentities" || !reflect.DeepEqual(v.Allowed, []string{"/Statement/0"}) {
								t.Fatal("Allow proof")
							}
						}
						if mode == "corrected" {
							e := r.Candidates[5].Evaluation
							if e.Resolution != "explicit_deny" || e.Decision != "does_not_match_trust" || !reflect.DeepEqual(e.DeniedBy, []string{"/Statement/1"}) {
								t.Fatal("Deny evidence")
							}
						}
					} else if !strings.Contains(string(stdout), subjects[5]) || !strings.Contains(string(stdout), "checked=6 approved_access=1") {
						t.Fatal("text identity/counts")
					}
				}
			}
			for _, tc := range []struct {
				before, after string
				exit          int
				counts        diffCounts
			}{{"narrow", "broad", 1, diffCounts{Compared: 6, Added: 1, Admitted: 1, NotAdmitted: 4, New: 1, NoViolation: 5}}, {"broad", "corrected", 0, diffCounts{Compared: 6, Removed: 1, Admitted: 1, NotAdmitted: 4, Resolved: 1, NoViolation: 5}}, {"broad", "broad", 0, diffCounts{Compared: 6, Admitted: 2, NotAdmitted: 4, Persistent: 1, NoViolation: 5}}, {"narrow", "narrow", 0, diffCounts{Compared: 6, Admitted: 1, NotAdmitted: 5, NoViolation: 6}}} {
				for _, format := range []string{"json", "text"} {
					stdout, stderr, code := invoke(t, coreBin, "diff", "--before-policy", paths[tc.before], "--after-policy", paths[tc.after], "--contract", contract, "--identities", candidates, "--role", arn, "--format", format)
					if code != tc.exit || len(stderr) != 0 {
						t.Fatal("diff exit")
					}
					if format == "json" {
						var r diffOutput
						decode(t, stdout, &r)
						if r.Version != 1 || r.Counts != tc.counts || len(r.Changes) != 6 {
							t.Fatalf("diff counts %+v", r.Counts)
						}
						if tc.before == "broad" && tc.after == "broad" && r.After.Counts.Violations != 1 {
							t.Fatal("persistent finding lost")
						}
					} else if !strings.Contains(string(stdout), "overall diff status:") {
						t.Fatal("text diff")
					}
				}
			}
		})
	}
}

func TestIncompleteAndUnsupportedConsumption(t *testing.T) {
	policies, contract, candidates, _ := labInputs(t, "legacy")
	args, out, _ := fixture(t, policies["broad"], true)
	_, _, code := invoke(t, collectorBin, args...)
	if code != 2 {
		t.Fatal("partial collector")
	}
	m := collection(t, out)
	stdout, stderr, code := invoke(t, coreBin, "check", "--policy", filepath.Join(out, filepath.FromSlash(m.Roles[0].Policy.File)), "--contract", contract, "--identities", candidates, "--role", arn)
	var check checkOutput
	decode(t, stdout, &check)
	if code != 1 || len(stderr) != 0 || check.Counts.Violations != 1 {
		t.Fatal("partial data lost definite violation")
	}
	unsupported := bytes.ReplaceAll(policies["broad"], []byte("StringLike"), []byte("StringNotLike"))
	args, out, _ = fixture(t, unsupported, false)
	_, _, code = invoke(t, collectorBin, args...)
	if code != 0 {
		t.Fatal("unsupported collection not complete")
	}
	m = collection(t, out)
	stdout, stderr, code = invoke(t, coreBin, "check", "--policy", filepath.Join(out, filepath.FromSlash(m.Roles[0].Policy.File)), "--contract", contract, "--identities", candidates, "--role", arn)
	decode(t, stdout, &check)
	if code != 2 || len(stderr) != 0 || check.Counts.Indeterminate != 6 {
		t.Fatal("offline unsupported classification")
	}
}
