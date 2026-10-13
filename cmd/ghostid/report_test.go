package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/policy"
	"github.com/changkevin51/ghostid/internal/report"
)

func requireTextReport(t *testing.T, text string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in text:\n%s", want, text)
		}
	}
}

func textRows(t *testing.T, text string, subs, statuses, decisions, resolutions []string) {
	t.Helper()
	sections := strings.Split(text, "\ncandidate ")
	if len(sections)-1 != len(subs) {
		t.Fatalf("candidate rows = %d, want %d", len(sections)-1, len(subs))
	}
	for i, sub := range subs {
		header := fmt.Sprintf("%q: status=%s approved=%t decision=%s", "/"+strconv.Itoa(i), statuses[i], i == 0, decisions[i])
		if resolutions[i] != "" {
			header += " resolution=" + resolutions[i]
		}
		if !strings.HasPrefix(sections[i+1], header+"\n") {
			t.Errorf("row %d header = %s", i, sections[i+1])
		}
		requireTextReport(t, sections[i+1], `  providerArn: "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"`, `  aud: "sts.amazonaws.com"`, "  sub: "+strconv.QuoteToASCII(sub))
		if statuses[i] == "indeterminate" {
			for _, forbidden := range []string{"resolution=", "allowed_by:", "denied_by:", "effect=", "value="} {
				if strings.Contains(sections[i+1], forbidden) {
					t.Errorf("indeterminate row includes %s", forbidden)
				}
			}
		}
	}
}

func TestCheckJSONFormatCompatibility(t *testing.T) {
	for _, tt := range []struct {
		policy string
		code   int
	}{{"prod-main.json", 0}, {"org-wildcard-stringlike.json", 1}, {"org-main-except-experimental.json", 0}, {"stringnotlike.json", 2}} {
		args := checkArgs(tt.policy, "prod-main.json", "prod-and-experimental.json")
		original, stderr, code := ghostid(t, args...)
		if stderr != "" || code != tt.code {
			t.Fatalf("default exit %d stderr %q", code, stderr)
		}
		explicit, stderr, code := ghostid(t, append(slices.Clone(args), "--format", "json")...)
		if explicit != original || stderr != "" || code != tt.code {
			t.Fatal("explicit JSON differs from default")
		}
		parseCheckOutput(t, explicit)
	}
}

func TestCheckTextEvaluations(t *testing.T) {
	path, _, _ := generatedFile(t, "six-contexts.json")
	subs := []string{
		"repo:ghostid-lab/production-deploy:ref:refs/heads/main",
		"repo:ghostid-lab/production-deploy:ref:refs/heads/feature/demo",
		"repo:ghostid-lab/production-deploy:ref:refs/tags/v1",
		"repo:ghostid-lab/production-deploy:environment:production",
		"repo:ghostid-lab/production-deploy:pull_request",
		"repo:ghostid-lab/experimental:ref:refs/heads/main",
	}
	for _, tt := range []struct {
		policy, status, counts           string
		code                             int
		statuses, decisions, resolutions []string
		wantCounts                       countsOutput
	}{
		{"prod-main.json", "no_violations_found", "checked=6 approved_access=1 violations=0 not_admitted=5 indeterminate=0", 0,
			[]string{"approved_access", "not_admitted", "not_admitted", "not_admitted", "not_admitted", "not_admitted"},
			[]string{"matches_trust", "does_not_match_trust", "does_not_match_trust", "does_not_match_trust", "does_not_match_trust", "does_not_match_trust"},
			[]string{"allow_match", "no_allow_match", "no_allow_match", "no_allow_match", "no_allow_match", "no_allow_match"}, countsOutput{Checked: 6, ApprovedAccess: 1, NotAdmitted: 5}},
		{"org-wildcard-stringlike.json", "violations_found", "checked=6 approved_access=1 violations=1 not_admitted=4 indeterminate=0", 1,
			[]string{"approved_access", "not_admitted", "not_admitted", "not_admitted", "not_admitted", "violation"},
			[]string{"matches_trust", "does_not_match_trust", "does_not_match_trust", "does_not_match_trust", "does_not_match_trust", "matches_trust"},
			[]string{"allow_match", "no_allow_match", "no_allow_match", "no_allow_match", "no_allow_match", "allow_match"}, countsOutput{Checked: 6, ApprovedAccess: 1, Violations: 1, NotAdmitted: 4}},
		{"org-main-except-experimental.json", "no_violations_found", "checked=6 approved_access=1 violations=0 not_admitted=5 indeterminate=0", 0,
			[]string{"approved_access", "not_admitted", "not_admitted", "not_admitted", "not_admitted", "not_admitted"},
			[]string{"matches_trust", "does_not_match_trust", "does_not_match_trust", "does_not_match_trust", "does_not_match_trust", "does_not_match_trust"},
			[]string{"allow_match", "no_allow_match", "no_allow_match", "no_allow_match", "no_allow_match", "explicit_deny"}, countsOutput{Checked: 6, ApprovedAccess: 1, NotAdmitted: 5}},
		{"stringnotlike.json", "indeterminate", "checked=6 approved_access=0 violations=0 not_admitted=0 indeterminate=6", 2,
			[]string{"indeterminate", "indeterminate", "indeterminate", "indeterminate", "indeterminate", "indeterminate"},
			[]string{"indeterminate", "indeterminate", "indeterminate", "indeterminate", "indeterminate", "indeterminate"},
			[]string{"", "", "", "", "", ""}, countsOutput{Checked: 6, Indeterminate: 6}},
	} {
		t.Run(tt.policy, func(t *testing.T) {
			args := checkArgs(tt.policy, "prod-main.json", "prod-and-experimental.json")
			args[6] = path
			jsonText, stderr, code := ghostid(t, append(slices.Clone(args), "--format", "json")...)
			if stderr != "" || code != tt.code {
				t.Fatalf("JSON exit %d stderr %q", code, stderr)
			}
			r := parseCheckOutput(t, jsonText)
			if r.Status != tt.status || r.Counts != tt.wantCounts {
				t.Fatalf("JSON metadata %s %+v", r.Status, r.Counts)
			}
			args = append(args, "--format", "text")
			text, stderr, code := ghostid(t, args...)
			if stderr != "" || code != tt.code {
				t.Fatalf("text exit %d stderr %q", code, stderr)
			}
			requireTextReport(t, text, "GhostID check\nstatus: "+tt.status, "scope: supplied_candidates", `roleArn (declared): "`+targetRole+`"`, "counts: "+tt.counts,
				"policy: "+strconv.QuoteToASCII(args[2]), "contract: "+strconv.QuoteToASCII(args[4]), "identities: "+strconv.QuoteToASCII(path))
			// Unsupported policy makes even the approved production row incomplete.
			textRows(t, text, subs, tt.statuses, tt.decisions, tt.resolutions)
			for i, candidate := range r.Candidates {
				if candidate.Status != tt.statuses[i] || candidate.Identity.Sub != subs[i] || candidate.Evaluation.Decision != tt.decisions[i] || candidate.Evaluation.Resolution != tt.resolutions[i] {
					t.Errorf("JSON row %d diverged from independent expectations", i)
				}
			}
			switch tt.policy {
			case "org-wildcard-stringlike.json":
				requireTextReport(t, text, `allowed_by: policy "/Statement/0"`, `contract "/approvedIdentities": No exact approved providerArn AND aud AND sub tuple matched.`, `sub StringLike: policy "/Statement/0/Condition/StringLike/token.actions.githubusercontent.com:sub" value="repo:ghostid-lab/*:ref:refs/heads/main" match=true`)
			case "stringnotlike.json":
				if strings.Count(text, `unsupported: policy "/Statement/0/Condition/StringNotLike"`) != 6 {
					t.Fatal("policy issues missing from candidate rows")
				}
			}
			second, stderr, code := ghostid(t, args...)
			if second != text || stderr != "" || code != tt.code {
				t.Fatal("repeated text changed")
			}
		})
	}
}

func TestCheckTextMixed(t *testing.T) {
	path, _, _ := generatedFile(t, "unicode-boundary.json")
	args := checkArgs("org-wildcard-stringlike.json", "prod-main.json", "prod-and-experimental.json")
	args[6] = path
	text, stderr, code := ghostid(t, append(slices.Clone(args), "--format", "text")...)
	if code != 2 || stderr != "" {
		t.Fatalf("mixed text exit %d stderr %q", code, stderr)
	}
	requireTextReport(t, text, "status: indeterminate", "counts: checked=3 approved_access=1 violations=1 not_admitted=0 indeterminate=1", "summary: Analysis incomplete; definite violations found among supplied candidates: 1.", `allowed_by: policy "/Statement/0"`, `unsupported: policy "/Statement/0/Condition/StringLike/token.actions.githubusercontent.com:sub"`)
	textRows(t, text, []string{"repo:ghostid-lab/production-deploy:ref:refs/heads/main", "repo:ghostid-lab/production-deploy:ref:refs/heads/déploiement", "repo:ghostid-lab/experimental:ref:refs/heads/main"}, []string{"approved_access", "indeterminate", "violation"}, []string{"matches_trust", "indeterminate", "matches_trust"}, []string{"allow_match", "", "allow_match"})
	jsonText, stderr, code := ghostid(t, args...)
	if code != 2 || stderr != "" {
		t.Fatal("mixed JSON exit changed")
	}
	r := parseCheckOutput(t, jsonText)
	if r.Counts != (countsOutput{Checked: 3, ApprovedAccess: 1, Violations: 1, Indeterminate: 1}) || r.Candidates[2].Status != "violation" || r.Candidates[1].Status != "indeterminate" {
		t.Fatal("mixed JSON semantics changed")
	}
}

func TestCheckTextDeny(t *testing.T) {
	for _, tc := range []struct {
		policy, contract string
		approved         bool
		deny             string
	}{
		{"org-main-except-experimental.json", "prod-main.json", false, "/Statement/1"},
		{"org-main-except-experimental.json", "prod-and-experimental.json", true, "/Statement/1"},
		{"org-main-except-experimental-reversed.json", "prod-main.json", false, "/Statement/0"},
		{"deny-experimental.json", "prod-main.json", false, "/Statement"},
	} {
		text, stderr, code := ghostid(t, append(checkArgs(tc.policy, tc.contract, "prod-and-experimental.json"), "--format", "text")...)
		if code != 0 || stderr != "" {
			t.Fatalf("deny exit %d stderr %q", code, stderr)
		}
		requireTextReport(t, text, fmt.Sprintf(`candidate "/1": status=not_admitted approved=%t decision=does_not_match_trust resolution=explicit_deny`, tc.approved), `denied_by: policy "`+tc.deny+`"`, `policy "`+tc.deny+`": effect=Deny match=true`, `value="repo:ghostid-lab/experimental:ref:refs/heads/main" match=true`)
		if strings.Contains(text, "finding:") || strings.Contains(text, "allowed_by:") {
			t.Fatal("denial presented as violation")
		}
		if tc.policy == "deny-experimental.json" {
			requireTextReport(t, text, "overridden_allows: none recorded.")
		} else if tc.deny == "/Statement/0" {
			requireTextReport(t, text, `overridden_allows: policy "/Statement/1" (effect=Allow match=true)`)
		} else {
			requireTextReport(t, text, `overridden_allows: policy "/Statement/0" (effect=Allow match=true)`)
		}
	}
}

func TestCheckTextAlternativesAndLabels(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "candidates with spaces, quote'.json")
	data := `[{"providerArn":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:ghostid-lab/production-deploy:ref:refs/heads/release"}]`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	args := checkArgs("prod-main-release.json", "prod-main.json", "prod-and-experimental.json")
	args[6] = path
	text, stderr, code := ghostid(t, append(slices.Clone(args), "--format", "text")...)
	if code != 1 || stderr != "" {
		t.Fatalf("alternative exit %d stderr %q", code, stderr)
	}
	requireTextReport(t, text, "identities: "+strconv.QuoteToASCII(path), "alternatives (OR)", `sub/0" value="repo:ghostid-lab/production-deploy:ref:refs/heads/main" match=false`, `sub/1" value="repo:ghostid-lab/production-deploy:ref:refs/heads/release" match=true`)
	args[2] = fixture("policies", "prod-or-experimental.json")
	args[6] = fixture("candidates", "prod-and-experimental.json")
	text, stderr, code = ghostid(t, append(args, "--format", "text")...)
	if code != 1 || stderr != "" {
		t.Fatal("grouped text failed")
	}
	requireTextReport(t, text, `allowed_by: policy "/Statement/1"`, `policy "/Statement/1": effect=Allow match=true`)
	text, stderr, code = ghostid(t, append(checkArgs("normalized-single.json", "nobody.json", "prod-and-experimental.json"), "--format", "text")...)
	if code != 1 || stderr != "" {
		t.Fatal("normalized text failed")
	}
	requireTextReport(t, text, `allowed_by: policy "/Statement"`, `providerArn: policy "/Statement/Principal/Federated/0"`, `aud/0" value="sts.amazonaws.com" match=true`)
}

func TestCheckFormatsAndHelp(t *testing.T) {
	base := checkArgs("prod-main.json", "prod-main.json", "prod-and-experimental.json")
	for _, value := range []string{"", "JSON", "Text", "markdown", " json", "text ", "x\n\x1b"} {
		stdout, stderr, code := ghostid(t, append(slices.Clone(base), "--format="+value)...)
		if code != 3 || stdout != "" || stderr == "" {
			t.Errorf("format %q: exit %d stdout %q stderr %q", value, code, stdout, stderr)
		}
	}
	stdout, stderr, code := ghostid(t, append(slices.Clone(base), "--format")...)
	if code != 3 || stdout != "" || stderr == "" {
		t.Fatal("missing format argument accepted")
	}
	stdout, stderr, code = ghostid(t, "check", "--format", "text", "-h")
	if code != 0 || stdout != "" || !strings.Contains(stderr, "[--format json|text]") || !strings.Contains(stderr, "json (default)") {
		t.Fatal("format help conventions changed")
	}
	for _, args := range [][]string{{"eval", "--policy", prodPolicy, "--identity", prodIdentity, "--format", "text"}, {"generate", "--inventory", fixture("inventories", "six-contexts.json"), "--format", "text"}} {
		stdout, stderr, code := ghostid(t, args...)
		if code != 3 || stdout != "" || stderr == "" {
			t.Fatal("another command accepted format")
		}
	}
}

func TestCheckTextFullTuples(t *testing.T) {
	const p = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
	const p2 = "arn:aws:iam::210987654321:oidc-provider/token.actions.githubusercontent.com"
	const sub = "repo:ghostid-lab/production-deploy:ref:refs/heads/main"
	policyData := `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Principal":{"Federated":"` + p + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":["sts.amazonaws.com","https://github.com/ghostid-lab"],"token.actions.githubusercontent.com:sub":"` + sub + `"}}},
		{"Effect":"Allow","Principal":{"Federated":"` + p2 + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:sub":"` + sub + `"}}}
	]}`
	candidateData := `[{"providerArn":"` + p + `","aud":"sts.amazonaws.com","sub":"` + sub + `"},
		{"providerArn":"` + p + `","aud":"https://github.com/ghostid-lab","sub":"` + sub + `"},
		{"providerArn":"` + p2 + `","aud":"sts.amazonaws.com","sub":"` + sub + `"}]`
	policyPath, candidatesPath := filepath.Join(t.TempDir(), "policy.json"), filepath.Join(t.TempDir(), "candidates.json")
	if err := os.WriteFile(policyPath, []byte(policyData), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(candidatesPath, []byte(candidateData), 0600); err != nil {
		t.Fatal(err)
	}
	args := checkArgs("prod-main.json", "prod-main.json", "prod-and-experimental.json")
	args[2], args[6] = policyPath, candidatesPath
	text, stderr, code := ghostid(t, append(slices.Clone(args), "--format", "text")...)
	if code != 1 || stderr != "" {
		t.Fatalf("tuple text exit %d stderr %q", code, stderr)
	}
	requireTextReport(t, text, "counts: checked=3 approved_access=1 violations=2 not_admitted=0 indeterminate=0")
	sections := strings.Split(text, "\ncandidate ")
	if len(sections) != 4 {
		t.Fatal("full tuple rows were merged")
	}
	requireTextReport(t, sections[1], `"/0": status=approved_access approved=true`, `  providerArn: "`+p+`"`, `  aud: "sts.amazonaws.com"`, `  sub: "`+sub+`"`)
	requireTextReport(t, sections[2], `"/1": status=violation approved=false`, `  providerArn: "`+p+`"`, `  aud: "https://github.com/ghostid-lab"`, `  sub: "`+sub+`"`, `allowed_by: policy "/Statement/0"`, `aud/0" value="sts.amazonaws.com" match=false`, `aud/1" value="https://github.com/ghostid-lab" match=true`)
	requireTextReport(t, sections[3], `"/2": status=violation approved=false`, `  providerArn: "`+p2+`"`, `  aud: "sts.amazonaws.com"`, `  sub: "`+sub+`"`, `allowed_by: policy "/Statement/1"`)
	jsonText, stderr, code := ghostid(t, args...)
	if code != 1 || stderr != "" {
		t.Fatal("tuple JSON exit changed")
	}
	r := parseCheckOutput(t, jsonText)
	if r.Counts != (countsOutput{Checked: 3, ApprovedAccess: 1, Violations: 2}) || !r.Candidates[0].Approved || r.Candidates[1].Approved || r.Candidates[2].Approved {
		t.Fatal("full tuple approval changed")
	}
}

type shortTextWriter struct{}

func (shortTextWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestCheckTextFailures(t *testing.T) {
	args := append(checkArgs("prod-main.json", "prod-main.json", "prod-and-experimental.json"), "--format", "text")
	for _, writer := range []io.Writer{failedWriter{}, shortTextWriter{}} {
		var stderr bytes.Buffer
		if code := run(args, writer, &stderr); code != 3 || !strings.Contains(stderr.String(), "write result") {
			t.Fatalf("write failure exit %d stderr %q", code, stderr.String())
		}
	}
	p, err := load(fixture("policies", "org-wildcard-stringlike.json"), policy.ParsePolicy)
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
	r := check.Evaluate(p, c, ids)
	r.Candidates[1].Evaluation.Checks[2].Pointer = "/missing"
	var stdout, stderr bytes.Buffer
	if writeCheck(p, r, report.Sources{}, "text", &stdout, &stderr) || stdout.Len() != 0 || !strings.Contains(stderr.String(), "ghostid: report:") {
		t.Fatal("inconsistent evidence produced partial output")
	}
}
