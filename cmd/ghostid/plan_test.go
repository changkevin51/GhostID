package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/report"
	"github.com/changkevin51/ghostid/internal/terraformplan"
)

type planSourceOutput struct {
	Kind            string `json:"kind"`
	PlanPath        string `json:"plan_path"`
	FormatVersion   string `json:"format_version"`
	ResourceAddress string `json:"resource_address"`
	ResourcePointer string `json:"resource_pointer"`
	PolicyPointer   string `json:"policy_pointer"`
	RoleBinding     string `json:"role_binding"`
}
type adapterIssueOutput struct {
	Code    string `json:"code"`
	Pointer string `json:"pointer"`
	Reason  string `json:"reason"`
}
type planOutput struct {
	Version int                  `json:"version"`
	Status  string               `json:"status"`
	Scope   string               `json:"scope"`
	RoleArn string               `json:"roleArn"`
	Source  planSourceOutput     `json:"source"`
	Issues  []adapterIssueOutput `json:"issues"`
	Check   *checkOutputReport   `json:"check"`
}

func parsePlanOutput(t *testing.T, stdout string) planOutput {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(stdout))
	dec.DisallowUnknownFields()
	var r planOutput
	if err := dec.Decode(&r); err != nil {
		t.Fatalf("undocumented plan output: %v\n%s", err, stdout)
	}
	if _, err := dec.Token(); err != io.EOF {
		t.Fatal("data after envelope")
	}
	var wire map[string]json.RawMessage
	if err := json.Unmarshal([]byte(stdout), &wire); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"version", "status", "scope", "roleArn", "source", "issues", "check"} {
		if _, ok := wire[key]; !ok {
			t.Errorf("missing envelope field %s", key)
		}
	}
	if r.Version != 1 || r.Scope != "selected_resource" || r.RoleArn != targetRole || r.Source.Kind != "terraform_plan" || r.Source.FormatVersion == "" || r.Source.ResourceAddress == "" {
		t.Fatalf("envelope metadata = %+v", r)
	}
	if r.Issues == nil {
		t.Fatal("issues is not an array")
	}
	for _, issue := range r.Issues {
		if issue.Code == "" || issue.Pointer == "" || issue.Reason == "" {
			t.Fatal("incomplete adapter issue")
		}
	}
	var src map[string]json.RawMessage
	json.Unmarshal(wire["source"], &src)
	for _, key := range []string{"kind", "plan_path", "format_version", "resource_address"} {
		if _, ok := src[key]; !ok {
			t.Errorf("missing source field %s", key)
		}
	}
	for key, value := range map[string]string{"resource_pointer": r.Source.ResourcePointer, "policy_pointer": r.Source.PolicyPointer, "role_binding": r.Source.RoleBinding} {
		if _, present := src[key]; present != (value != "") {
			t.Errorf("incorrect omission of %s", key)
		}
	}
	if r.Check != nil {
		parseCheckOutput(t, string(wire["check"]))
	} else if string(wire["check"]) != "null" {
		t.Fatal("unavailable check must be null")
	}
	return r
}

func planArgs(name string) []string {
	return []string{"check-plan", "--plan", fixture("plans", name), "--resource", "aws_iam_role.deploy", "--contract", fixture("contracts", "prod-main.json"), "--identities", fixture("candidates", "prod-and-experimental.json"), "--role", targetRole}
}

func TestCheckPlanEvaluations(t *testing.T) {
	path, _, _ := generatedFile(t, "six-contexts.json")
	for _, tc := range []struct {
		file, raw, status, binding, code, issuePointer string
		exit                                           int
		counts                                         *countsOutput
	}{
		{"narrow.json", "prod-main.json", "no_violations_found", "planned_arn_matched", "", "", 0, &countsOutput{Checked: 6, ApprovedAccess: 1, NotAdmitted: 5}},
		{"broad.json", "org-wildcard-stringlike.json", "violations_found", "planned_arn_matched", "", "", 1, &countsOutput{Checked: 6, ApprovedAccess: 1, Violations: 1, NotAdmitted: 4}},
		{"deny-corrected.json", "org-main-except-experimental.json", "no_violations_found", "planned_arn_matched", "", "", 0, &countsOutput{Checked: 6, ApprovedAccess: 1, NotAdmitted: 5}},
		{"unknown-policy.json", "", "indeterminate", "planned_arn_matched", "policy_unknown", "/resource_changes/0/change/after_unknown/assume_role_policy", 2, nil},
		{"unsupported-policy.json", "stringnotlike.json", "indeterminate", "planned_arn_matched", "", "", 2, &countsOutput{Checked: 6, Indeterminate: 6}},
		{"create-unknown-arn.json", "org-wildcard-stringlike.json", "violations_found", "declared_role_only", "", "", 1, &countsOutput{Checked: 6, ApprovedAccess: 1, Violations: 1, NotAdmitted: 4}},
		{"errored-broad.json", "org-wildcard-stringlike.json", "indeterminate", "planned_arn_matched", "plan_errored", "/errored", 2, &countsOutput{Checked: 6, ApprovedAccess: 1, Violations: 1, NotAdmitted: 4}},
		{"sensitive-policy.json", "", "indeterminate", "planned_arn_matched", "sensitive_policy", "/resource_changes/0/change/after_sensitive/assume_role_policy", 2, nil},
		{"sensitive-arn.json", "", "indeterminate", "", "sensitive_role_arn", "/resource_changes/0/change/after_sensitive/arn", 2, nil},
	} {
		t.Run(tc.file, func(t *testing.T) {
			args := planArgs(tc.file)
			args[8] = path
			stdout, stderr, exit := ghostid(t, args...)
			if exit != tc.exit || stderr != "" {
				t.Fatalf("plan exit %d want %d stderr %q", exit, tc.exit, stderr)
			}
			r := parsePlanOutput(t, stdout)
			if r.Status != tc.status || r.Source.PlanPath != args[2] || r.Source.RoleBinding != tc.binding || r.Source.ResourcePointer != "/resource_changes/0" {
				t.Fatalf("metadata = %+v", r)
			}
			if (r.Check != nil) != (tc.counts != nil) {
				t.Fatal("check availability changed")
			}
			if tc.code != "" {
				if len(r.Issues) != 1 || r.Issues[0].Code != tc.code || r.Issues[0].Pointer != tc.issuePointer {
					t.Fatalf("issues = %+v", r.Issues)
				}
			} else if len(r.Issues) != 0 {
				t.Fatal("unexpected adapter issues")
			}
			if r.Check != nil {
				if r.Check.Counts != *tc.counts || len(r.Check.Candidates) != 6 {
					t.Fatalf("nested counts = %+v want %+v", r.Check.Counts, *tc.counts)
				}
				if r.Check.Candidates[5].Identity.Sub != "repo:ghostid-lab/experimental:ref:refs/heads/main" || r.Check.Candidates[5].Pointer != "/5" {
					t.Fatal("candidate identity/provenance lost")
				}
				if tc.raw == "org-wildcard-stringlike.json" {
					if r.Check.Candidates[5].Violation == nil || !slices.Equal(r.Check.Candidates[5].Violation.AllowedBy, []string{"/Statement/0"}) {
						t.Fatal("experimental counterexample lost")
					}
				}
				if tc.raw == "org-main-except-experimental.json" && !slices.Equal(r.Check.Candidates[5].Evaluation.DeniedBy, []string{"/Statement/1"}) {
					t.Fatal("explicit denial lost")
				}
				rawArgs := checkArgs(tc.raw, "prod-main.json", "prod-and-experimental.json")
				rawArgs[6] = path
				raw, rawErr, rawExit := ghostid(t, rawArgs...)
				if rawErr != "" || rawExit > 2 {
					t.Fatal("raw comparison failed")
				}
				if !reflect.DeepEqual(*r.Check, parseCheckOutput(t, raw)) {
					t.Fatal("nested result differs from raw policy checker")
				}
			}
			explicit, stderr, exit := ghostid(t, append(slices.Clone(args), "--format", "json")...)
			if explicit != stdout || stderr != "" || exit != tc.exit {
				t.Fatal("explicit/default JSON differ")
			}
			text, stderr, exit := ghostid(t, append(slices.Clone(args), "--format", "text")...)
			if exit != tc.exit || stderr != "" {
				t.Fatalf("text exit %d want %d stderr %q", exit, tc.exit, stderr)
			}
			requireTextReport(t, text, "GhostID check-plan\nstatus: "+tc.status, "scope: selected_resource", "plan: "+strconv.QuoteToASCII(args[2]), `resource (requested): "aws_iam_role.deploy"`, "overall check-plan status: "+tc.status+"\n")
			if tc.binding != "" {
				requireTextReport(t, text, "role_binding: "+tc.binding)
			}
			if r.Check == nil {
				requireTextReport(t, text, "candidate evaluation: unavailable (check=null)", `code="`+tc.code+`"`)
				for _, forbidden := range []string{"counts:", "candidate \"/", "allowed_by:", "denied_by:", "resolution="} {
					if strings.Contains(text, forbidden) {
						t.Fatalf("unavailable policy fabricated %s", forbidden)
					}
				}
			} else {
				requireTextReport(t, text, "nested check (candidate evaluation only; overall check-plan status remains above):", "  GhostID check\n", "DECODED JSON string", `policy_pointer (outer plan attribute): "/resource_changes/0/change/after/assume_role_policy"`)
				if strings.Contains(text, "assume_role_policy/Statement") {
					t.Fatal("inner pointer appended into an outer JSON string")
				}
				if tc.file == "errored-broad.json" {
					requireTextReport(t, text, "status: indeterminate", "  status: violations_found", `  allowed_by: policy "/Statement/0"`, `  candidate "/5": status=violation`)
				}
			}
			if strings.Contains(stdout, "SENSITIVE-") || strings.Contains(text, "SENSITIVE-") {
				t.Fatal("sensitive contents leaked")
			}
		})
	}
}

func TestCheckPlanSelection(t *testing.T) {
	for _, name := range []string{"multiple-resources.json", "deposed-current.json"} {
		stdout, stderr, exit := ghostid(t, planArgs(name)...)
		if exit != 0 || stderr != "" {
			t.Fatalf("exact selected narrow role: exit %d stderr %q", exit, stderr)
		}
		r := parsePlanOutput(t, stdout)
		if r.Check == nil || r.Status != "no_violations_found" || r.Check.Counts != (countsOutput{Checked: 2, ApprovedAccess: 1, NotAdmitted: 1}) {
			t.Fatal("wrong role policy selected")
		}
		if r.Source.ResourcePointer != "/resource_changes/1" || r.Source.PolicyPointer != "/resource_changes/1/change/after/assume_role_policy" {
			t.Fatal("selected pointer incorrect")
		}
	}
	args := planArgs("module-role.json")
	args[4] = `module.delivery[0].module.roles.aws_iam_role.deploy["production"]`
	stdout, stderr, exit := ghostid(t, args...)
	if exit != 1 || stderr != "" {
		t.Fatal("module instance exact selection failed")
	}
	r := parsePlanOutput(t, stdout)
	if r.Source.ResourceAddress != args[4] || r.Check.Candidates[1].Violation == nil {
		t.Fatal("module address or counterexample lost")
	}
	for _, wrong := range []string{"aws_iam_role.deploy", "module.delivery.aws_iam_role.deploy", args[4] + " "} {
		copy := slices.Clone(args)
		copy[4] = wrong
		stdout, stderr, exit := ghostid(t, copy...)
		if exit != 3 || stdout != "" || stderr == "" {
			t.Fatal("non-exact selection accepted")
		}
	}
}

func TestCheckPlanUnknownNeverClean(t *testing.T) {
	args := planArgs("unknown-policy.json")
	args[6] = fixture("contracts", "prod-and-experimental.json")
	for _, format := range []string{"json", "text"} {
		stdout, stderr, code := ghostid(t, append(slices.Clone(args), "--format", format)...)
		if code != 2 || stderr != "" {
			t.Fatalf("unknown policy became complete: exit %d stderr %q", code, stderr)
		}
		if format == "json" {
			r := parsePlanOutput(t, stdout)
			if r.Check != nil || r.Status != "indeterminate" {
				t.Fatal("unknown policy fabricated a clean check")
			}
		} else {
			requireTextReport(t, stdout, "status: indeterminate", "candidate evaluation: unavailable (check=null)")
		}
	}
}

func TestCheckPlanErrorsAndInputPrecedence(t *testing.T) {
	for _, name := range []string{"malformed-policy.json", "arn-mismatch.json"} {
		for _, format := range []string{"json", "text"} {
			stdout, stderr, exit := ghostid(t, append(planArgs(name), "--format", format)...)
			if exit != 3 || stdout != "" || stderr == "" {
				t.Fatal("invalid plan produced an analysis")
			}
		}
	}
	for _, name := range []string{"unknown-policy.json", "sensitive-policy.json"} {
		for _, invalid := range []struct {
			index            int
			path, diagnostic string
		}{{6, fixture("contracts", "invalid-later-entry.json"), "/approvedIdentities/1"}, {8, fixture("candidates", "invalid-later-entry.json"), "/1"}, {10, "arn:aws:iam::123456789012:role/other", "--role"}} {
			for _, format := range []string{"json", "text"} {
				args := planArgs(name)
				args[invalid.index] = invalid.path
				stdout, stderr, exit := ghostid(t, append(args, "--format", format)...)
				if exit != 3 || stdout != "" || !strings.Contains(stderr, invalid.diagnostic) {
					t.Fatalf("unavailable plan hid later input error: exit %d stdout %q stderr %q", exit, stdout, stderr)
				}
			}
		}
	}
	base := planArgs("narrow.json")
	for _, index := range []int{2, 4, 6, 8, 10} {
		for _, kind := range []string{"empty", "missing"} {
			args := slices.Clone(base)
			if kind == "empty" {
				args[index] = ""
			} else {
				args = append(args[:index-1], args[index+1:]...)
			}
			stdout, stderr, exit := ghostid(t, args...)
			if exit != 3 || stdout != "" || stderr == "" {
				t.Fatal("missing/empty input accepted")
			}
		}
		if index == 2 || index == 6 || index == 8 {
			args := slices.Clone(base)
			args[index] = filepath.Join(t.TempDir(), "absent.json")
			stdout, stderr, exit := ghostid(t, args...)
			if exit != 3 || stdout != "" || stderr == "" {
				t.Fatal("unreadable file produced report")
			}
		}
	}
	for _, extra := range [][]string{{"--format="}, {"--format", "JSON"}, {"--format", "Text"}, {"--format", "markdown"}, {"--format"}, {"--policy", "x"}, {"--inventory", "x"}, {"extra"}} {
		stdout, stderr, exit := ghostid(t, append(slices.Clone(base), extra...)...)
		if exit != 3 || stdout != "" || stderr == "" {
			t.Fatal("bad argument accepted")
		}
	}
	for _, data := range []string{`{}`, `[]`, `{} {}`, `{"format_version":"1.2","resource_changes":[]}`, `{"format_version":"1.2","format_version":"1.2"}`} {
		path := filepath.Join(t.TempDir(), "bad-plan.json")
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		args := slices.Clone(base)
		args[2] = path
		stdout, stderr, exit := ghostid(t, append(args, "--format", "text")...)
		if exit != 3 || stdout != "" || stderr == "" {
			t.Fatal("strict plan error accepted")
		}
	}
	stdout, stderr, exit := ghostid(t, "check-plan", "-h")
	if exit != 0 || stdout != "" || !strings.Contains(stderr, "usage: ghostid check-plan") || !strings.Contains(stderr, "json (default)") {
		t.Fatal("help conventions changed")
	}
}

func TestCheckPlanUnavailableVersionAndOutputFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "future-plan.json")
	if err := os.WriteFile(path, []byte(`{"format_version":"2.0"}`), 0600); err != nil {
		t.Fatal(err)
	}
	args := planArgs("narrow.json")
	args[2] = path
	stdout, stderr, exit := ghostid(t, args...)
	if exit != 2 || stderr != "" {
		t.Fatal("unsupported major was not indeterminate")
	}
	r := parsePlanOutput(t, stdout)
	if r.Check != nil || len(r.Issues) != 1 || r.Issues[0].Code != "unsupported_format_version" || r.Source.ResourcePointer != "" || r.Source.PolicyPointer != "" || r.Source.RoleBinding != "" {
		t.Fatal("unsupported major fabricated successful selection")
	}
	for _, format := range []string{"json", "text"} {
		for _, writer := range []io.Writer{failedWriter{}, shortTextWriter{}} {
			var diagnostic bytes.Buffer
			if code := run(append(planArgs("broad.json"), "--format", format), writer, &diagnostic); code != 3 || !strings.Contains(diagnostic.String(), "write result") {
				t.Fatalf("output failure: exit %d stderr %q", code, diagnostic.String())
			}
		}
	}
	e, err := terraformplan.Parse(readPlanForTest(t, "broad.json"), "aws_iam_role.deploy")
	if err != nil {
		t.Fatal(err)
	}
	c, err := load(fixture("contracts", "prod-main.json"), check.ParseContract)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := load(fixture("candidates", "prod-and-experimental.json"), check.ParseCandidates)
	if err != nil {
		t.Fatal(err)
	}
	result, err := terraformplan.Evaluate(e, c, ids, "plan.json")
	if err != nil {
		t.Fatal(err)
	}
	result.Check.Candidates[1].Evaluation.Checks[2].Pointer = "/missing"
	var out, diagnostic bytes.Buffer
	if writePlan(*e.Policy, result, report.Sources{}, "text", &out, &diagnostic) || out.Len() != 0 || !strings.Contains(diagnostic.String(), "ghostid: report:") {
		t.Fatal("inconsistent policy evidence produced partial plan text")
	}
}

func readPlanForTest(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(fixture("plans", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}
