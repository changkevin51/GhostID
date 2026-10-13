package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/policy"
)

const (
	provider     = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
	audience     = "sts.amazonaws.com"
	role         = "arn:aws:iam::123456789012:role/production-deploy"
	prod         = "repo:ghostid-lab/production-deploy:ref:refs/heads/main"
	experimental = "repo:ghostid-lab/experimental:ref:refs/heads/main"
	unicodeSub   = "repo:ghostid-lab/production-deploy:ref:refs/heads/déploiement"
	audKey       = "token.actions.githubusercontent.com:aud"
	subKey       = "token.actions.githubusercontent.com:sub"
)

var labels = Sources{Policy: "policy.json", Contract: "contract.json", Identities: "candidates.json"}

func statement(at, effect, sub, op string) policy.Statement {
	audAt, subAt := at+"/Condition/StringEquals/"+audKey, at+"/Condition/"+op+"/"+subKey
	return policy.Statement{Pointer: at, Effect: effect, Provider: provider, ProviderPointer: at + "/Principal/Federated", Clauses: []policy.Clause{
		{Field: "aud", Operator: "StringEquals", Pointer: audAt, Values: []policy.Value{{Text: audience, Pointer: audAt}}},
		{Field: "sub", Operator: op, Pointer: subAt, Values: []policy.Value{{Text: sub, Pointer: subAt}}},
	}}
}

func recorded(st policy.Statement, match bool, sub bool) policy.StatementResult {
	return policy.StatementResult{Statement: st.Pointer, Effect: st.Effect, Match: match, Checks: []policy.Check{
		{Field: "providerArn", Pointer: st.ProviderPointer, Match: true},
		{Field: "aud", Operator: "StringEquals", Pointer: st.Clauses[0].Pointer, Match: true},
		{Field: "sub", Operator: st.Clauses[1].Operator, Pointer: st.Clauses[1].Pointer, Match: sub},
	}}
}

func row(at, sub string, status check.CandidateStatus, approved bool, e policy.Result) check.CandidateResult {
	return check.CandidateResult{Pointer: at, Identity: policy.Identity{ProviderArn: provider, Aud: audience, Sub: sub}, Status: status, Approved: approved, Evaluation: e}
}

func violation(at, sub string, e policy.Result, allowed ...string) check.CandidateResult {
	r := row(at, sub, check.ViolationFound, false, e)
	r.Violation = &check.Violation{RoleArn: role, ContractPointer: "/approvedIdentities", AllowedBy: allowed, Reason: "ignored diagnostic"}
	return r
}

func result(status check.Status, counts check.Counts, rows ...check.CandidateResult) check.Result {
	return check.Result{Status: status, Scope: "supplied_candidates", RoleArn: role, Counts: counts, Candidates: rows}
}

func flat(st policy.Statement, decision policy.Decision, resolution policy.Resolution, match bool) policy.Result {
	return policy.Result{Decision: decision, Scope: policy.Scope, Statement: st.Pointer, Effect: st.Effect, Checks: recorded(st, match, match).Checks, Resolution: resolution}
}

func render(t *testing.T, p policy.Policy, r check.Result) string {
	t.Helper()
	data, err := CheckText(p, r, labels)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func contains(t *testing.T, text string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in report:\n%s", want, text)
		}
	}
}

func absent(t *testing.T, text string, unwanted ...string) {
	t.Helper()
	for _, s := range unwanted {
		if strings.Contains(text, s) {
			t.Errorf("unexpected %q in report:\n%s", s, text)
		}
	}
}

func broad() (policy.Policy, check.Result) {
	st := statement("/Statement/0", "Allow", "repo:ghostid-lab/*:ref:refs/heads/main", "StringLike")
	e := flat(st, policy.MatchesTrust, policy.AllowMatch, true)
	return policy.Policy{Statements: []policy.Statement{st}}, result(check.ViolationsFound, check.Counts{Checked: 2, ApprovedAccess: 1, Violations: 1}, row("/0", prod, check.ApprovedAccess, true, e), violation("/1", experimental, e, "/Statement/0"))
}

func denied() (policy.Policy, check.Result) {
	allow := statement("/Statement/0", "Allow", "repo:ghostid-lab/*:ref:refs/heads/main", "StringLike")
	deny := statement("/Statement/1", "Deny", experimental, "StringEquals")
	e := policy.Result{Scope: policy.Scope, Decision: policy.DoesNotMatchTrust, Resolution: policy.ExplicitDeny, DeniedBy: []string{"/Statement/1"}, Statements: []policy.StatementResult{recorded(allow, true, true), recorded(deny, true, true)}}
	return policy.Policy{Statements: []policy.Statement{allow, deny}}, result(check.NoViolations, check.Counts{Checked: 1, NotAdmitted: 1}, row("/0", experimental, check.NotAdmitted, true, e))
}

func mixed() (policy.Policy, check.Result) {
	p, r := broad()
	r.Status = check.Indeterminate
	r.Counts = check.Counts{Checked: 3, ApprovedAccess: 1, Violations: 1, Indeterminate: 1}
	e := policy.Result{Scope: policy.Scope, Decision: policy.Indeterminate, Statement: "/Statement/0", Unsupported: []policy.Issue{{Pointer: "/Statement/0/Condition/StringLike/" + subKey, Reason: "diagnostic \"example\"\nwith newline"}}}
	r.Candidates = []check.CandidateResult{r.Candidates[0], row("/1", unicodeSub, check.CandidateIndeterminate, false, e), r.Candidates[1]}
	r.Candidates[2].Pointer = "/2"
	return p, r
}

func TestGoldenReports(t *testing.T) {
	for _, tc := range []struct {
		name string
		make func() (policy.Policy, check.Result)
	}{{"broad", broad}, {"deny", denied}, {"mixed", mixed}} {
		t.Run(tc.name, func(t *testing.T) {
			p, r := tc.make()
			got := render(t, p, r)
			want, err := os.ReadFile(filepath.Join("testdata", tc.name+".txt"))
			if err != nil {
				t.Fatal(err)
			}
			// Git may check text fixtures out with CRLF; the report must still use LF.
			if got != strings.ReplaceAll(string(want), "\r\n", "\n") {
				t.Errorf("golden mismatch:\n%s", got)
			}
		})
	}
}

func TestMixedResult(t *testing.T) {
	p, r := mixed()
	text := render(t, p, r)
	contains(t, text, "status: indeterminate", "counts: checked=3 approved_access=1 violations=1 not_admitted=0 indeterminate=1", "summary: Analysis incomplete; definite violations found among supplied candidates: 1.", `candidate "/1": status=indeterminate approved=false decision=indeterminate`, `candidate "/2": status=violation approved=false decision=matches_trust resolution=allow_match`, `sub: "repo:ghostid-lab/experimental:ref:refs/heads/main"`, `allowed_by: policy "/Statement/0"`, `reason="diagnostic \"example\"\nwith newline"`)
	i := strings.Index(text, `candidate "/1"`)
	j := strings.Index(text, `candidate "/2"`)
	if i < 0 || j <= i {
		t.Fatal("candidate source order lost")
	}
	absent(t, text[i:j], "resolution=", "allowed_by:", "denied_by:", "effect=", "value=")
	r.Candidates[1].Approved = true
	contains(t, render(t, p, r), `candidate "/1": status=indeterminate approved=true decision=indeterminate`)
}

func TestExplicitDeny(t *testing.T) {
	p, r := denied()
	text := render(t, p, r)
	contains(t, text, "summary: No violations found among supplied candidates.", `status=not_admitted approved=true decision=does_not_match_trust resolution=explicit_deny`, `denied_by: policy "/Statement/1"`, `overridden_allows: policy "/Statement/0" (effect=Allow match=true)`, `policy "/Statement/1": effect=Deny match=true`, `value="repo:ghostid-lab/experimental:ref:refs/heads/main" match=true`)
	absent(t, text, "finding:", "allowed_by:", "resolution=no_allow_match")
	st := statement("/Statement", "Deny", experimental, "StringLike")
	st.ProviderPointer += "/0"
	e := flat(st, policy.DoesNotMatchTrust, policy.ExplicitDeny, true)
	e.DeniedBy = []string{"/Statement"}
	p = policy.Policy{Statements: []policy.Statement{st}}
	r = result(check.NoViolations, check.Counts{Checked: 1, NotAdmitted: 1}, row("/0", experimental, check.NotAdmitted, false, e))
	contains(t, render(t, p, r), `denied_by: policy "/Statement"`, "overridden_allows: none recorded.", `providerArn: policy "/Statement/Principal/Federated/0"`)
}

func TestAlternativesAndClauses(t *testing.T) {
	st := statement("/Statement/0", "Allow", prod, "StringEquals")
	cl := &st.Clauses[1]
	cl.Array = true
	cl.Values = []policy.Value{{Text: prod, Pointer: cl.Pointer + "/0"}, {Text: experimental, Pointer: cl.Pointer + "/1"}, {Text: experimental, Pointer: cl.Pointer + "/2"}}
	likeAt := "/Statement/0/Condition/StringLike/" + subKey
	st.Clauses = append(st.Clauses, policy.Clause{Field: "sub", Operator: "StringLike", Pointer: likeAt, Array: true, Values: []policy.Value{{Text: "repo:ghostid-lab/*", Pointer: likeAt + "/0"}}})
	e := flat(st, policy.MatchesTrust, policy.AllowMatch, true)
	e.Checks[2].Alternatives = []policy.AlternativeCheck{{Pointer: cl.Pointer + "/0", Match: false}, {Pointer: cl.Pointer + "/1", Match: true}, {Pointer: cl.Pointer + "/2", Match: true}}
	e.Checks = append(e.Checks, policy.Check{Field: "sub", Operator: "StringLike", Pointer: likeAt, Match: true, Alternatives: []policy.AlternativeCheck{{Pointer: likeAt + "/0", Match: true}}})
	r := result(check.ViolationsFound, check.Counts{Checked: 1, Violations: 1}, violation("/0", experimental, e, "/Statement/0"))
	text := render(t, policy.Policy{Statements: []policy.Statement{st}}, r)
	contains(t, text, "provider and all clauses (AND)", "StringEquals:", "StringLike:", "match=true; alternatives (OR)", `sub/0" value="repo:ghostid-lab/production-deploy:ref:refs/heads/main" match=false`, `sub/1" value="repo:ghostid-lab/experimental:ref:refs/heads/main" match=true`, `sub/2" value="repo:ghostid-lab/experimental:ref:refs/heads/main" match=true`)
	if strings.Count(text, "alternatives (OR)") != 2 {
		t.Fatal("singleton array presentation lost")
	}
	// Recorded booleans take precedence over what a fresh literal comparison would find.
	r.Candidates[0].Identity.Sub = prod
	contains(t, render(t, policy.Policy{Statements: []policy.Statement{st}}, r), `sub/0" value="repo:ghostid-lab/production-deploy:ref:refs/heads/main" match=false`, `sub/1" value="repo:ghostid-lab/experimental:ref:refs/heads/main" match=true`)
}

func fixtureResult(t *testing.T, policyName, contractName, candidatesName string) (policy.Policy, check.Result) {
	t.Helper()
	read := func(dir, name string) []byte {
		data, err := os.ReadFile(filepath.Join("..", "..", "testdata", dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	p, err := policy.ParsePolicy(read("policies", policyName))
	if err != nil {
		t.Fatal(err)
	}
	c, err := check.ParseContract(read("contracts", contractName))
	if err != nil {
		t.Fatal(err)
	}
	rows, err := check.ParseCandidates(read("candidates", candidatesName))
	if err != nil {
		t.Fatal(err)
	}
	return p, check.Evaluate(p, c, rows)
}

func TestNormalizationAndIncompletePolicy(t *testing.T) {
	p, r := fixtureResult(t, "normalized-single.json", "nobody.json", "prod-and-experimental.json")
	text := render(t, p, r)
	contains(t, text, `allowed_by: policy "/Statement"`, `providerArn: policy "/Statement/Principal/Federated/0"`, `aud/0" value="sts.amazonaws.com" match=true`, `sub/0" value="repo:ghostid-lab/production-deploy:ref:refs/heads/main" match=true`)
	absent(t, text, "/Action/", "denied_by:")
	p, r = fixtureResult(t, "stringnotlike.json", "prod-main.json", "prod-and-experimental.json")
	text = render(t, p, r)
	contains(t, text, "checked=2 approved_access=0 violations=0 not_admitted=0 indeterminate=2", `candidate "/0": status=indeterminate approved=true`, `unsupported: policy "/Statement/0/Condition/StringNotLike"`)
	absent(t, text, "resolution=", "effect=", "allowed_by:", "denied_by:", "value=")
	if strings.Count(text, "unsupported: policy") != 2 {
		t.Fatal("an issue was suppressed")
	}
	for _, field := range []string{"aud", "sub"} {
		st := statement("/Statement/0", "Allow", "*", "StringLike")
		if field == "aud" {
			st.Clauses[0].Operator = "StringLike"
			st.Clauses[0].Values[0].Text = "*"
		}
		id := policy.Identity{ProviderArn: provider, Aud: audience, Sub: prod}
		if field == "aud" {
			id.Aud = "é"
		} else {
			id.Sub = unicodeSub
		}
		p = policy.Policy{Statements: []policy.Statement{st}}
		r = check.Evaluate(p, check.Contract{RoleArn: role, Approved: []policy.Identity{id}}, []check.Candidate{{Pointer: "/0", Identity: id}})
		contains(t, render(t, p, r), "status=indeterminate approved=true decision=indeterminate", "unsupported: policy")
	}
}

func TestNonviolationsAndOpaqueSubjects(t *testing.T) {
	for _, approved := range []bool{false, true} {
		st := statement("/Statement/0", "Allow", prod, "StringEquals")
		r := result(check.NoViolations, check.Counts{Checked: 1, NotAdmitted: 1}, row("/0", experimental, check.NotAdmitted, approved, flat(st, policy.DoesNotMatchTrust, policy.NoAllowMatch, false)))
		text := render(t, policy.Policy{Statements: []policy.Statement{st}}, r)
		contains(t, text, "resolution=no_allow_match", "summary: No violations found among supplied candidates.")
		absent(t, text, "finding:", "denied_by:", "allowed_by:", "value=", "unauthorized", "SAFE", "PASS")
	}
	p, r := broad()
	r.Candidates[1].Identity.Sub = "opaque:custom@subject/%3A"
	r.Candidates[1].Identity.Aud = "another-audience"
	r.Candidates[1].Identity.ProviderArn = "another-provider"
	contains(t, render(t, p, r), `providerArn: "another-provider"`, `aud: "another-audience"`, `sub: "opaque:custom@subject/%3A"`, "No exact approved providerArn AND aud AND sub tuple matched.")
}

func TestNumericOrderAndDuplicates(t *testing.T) {
	for _, effect := range []string{"Allow", "Deny"} {
		var p policy.Policy
		var reports []policy.StatementResult
		pointers := []string{"/Statement/0", "/Statement/1", "/Statement/2", "/Statement/3", "/Statement/4", "/Statement/5", "/Statement/6", "/Statement/7", "/Statement/8", "/Statement/9", "/Statement/10", "/Statement/11"}
		for i, at := range pointers {
			st := statement(at, effect, experimental, "StringEquals")
			p.Statements = append(p.Statements, st)
			reports = append(reports, recorded(st, i == 2 || i == 10, i == 2 || i == 10))
		}
		e := policy.Result{Scope: policy.Scope, Decision: policy.MatchesTrust, Resolution: policy.AllowMatch, Statements: reports}
		candidate := violation("/0", experimental, e, "/Statement/2", "/Statement/10")
		status, counts := check.ViolationsFound, check.Counts{Checked: 12, Violations: 12}
		if effect == "Deny" {
			e.Decision, e.Resolution, e.DeniedBy = policy.DoesNotMatchTrust, policy.ExplicitDeny, []string{"/Statement/2", "/Statement/10"}
			candidate = row("/0", experimental, check.NotAdmitted, false, e)
			status, counts = check.NoViolations, check.Counts{Checked: 12, NotAdmitted: 12}
		}
		r := result(status, counts)
		rows := []string{"/0", "/1", "/2", "/3", "/4", "/5", "/6", "/7", "/8", "/9", "/10", "/11"}
		for _, at := range rows {
			copy := candidate
			copy.Pointer = at
			r.Candidates = append(r.Candidates, copy)
		}
		text := render(t, p, r)
		last := -1
		for _, at := range rows {
			pos := strings.Index(text, "candidate "+strconv.Quote(at)+":")
			if pos <= last {
				t.Fatalf("candidate order lost at %s", at)
			}
			last = pos
		}
		contains(t, text, `policy "/Statement/2", policy "/Statement/10"`)
		if strings.Count(text, `effect=`+effect+` match=true;`) != 24 {
			t.Fatal("duplicate statement/candidate evidence suppressed")
		}
	}
}

func TestEscaping(t *testing.T) {
	cases := []struct{ raw, quoted string }{
		{"plain:/%3A", `"plain:/%3A"`}, {"a\"b\\c", `"a\"b\\c"`}, {"x\ny\tz\x1b[31m\x7f", `"x\ny\tz\x1b[31m\x7f"`},
		{"é\u200b\u202e\u00a0\u2028", `"\u00e9\u200b\u202e\u00a0\u2028"`}, {"e\u0301", `"e\u0301"`}, {"😀", `"\U0001f600"`},
	}
	for _, tc := range cases {
		if got := quote(tc.raw); got != tc.quoted {
			t.Errorf("quote = %s, want %s", got, tc.quoted)
		}
		decoded, err := strconv.Unquote(tc.quoted)
		if err != nil || decoded != tc.raw {
			t.Fatal("quoting lost data")
		}
		p, r := broad()
		st := &p.Statements[0]
		st.Provider = tc.raw
		st.ProviderPointer = "provider/" + tc.raw
		st.Clauses[1].Values[0].Text = tc.raw
		r.Candidates[1].Evaluation.Checks[0].Pointer = st.ProviderPointer
		for i := range r.Candidates {
			r.Candidates[i].Identity = policy.Identity{ProviderArn: tc.raw, Aud: tc.raw, Sub: tc.raw}
		}
		r.Candidates[1].Pointer = tc.raw
		data, err := CheckText(p, r, Sources{Policy: tc.raw, Contract: tc.raw, Identities: tc.raw})
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		contains(t, text, "policy: "+tc.quoted, "contract: "+tc.quoted, "identities: "+tc.quoted, "candidate "+tc.quoted+":", "  providerArn: "+tc.quoted, "  aud: "+tc.quoted, "  sub: "+tc.quoted, "value="+tc.quoted)
		for _, b := range data {
			if b >= 127 || (b < 32 && b != '\n') {
				t.Fatal("unsafe raw character in text")
			}
		}
	}
	p := policy.Policy{Unsupported: []policy.Issue{{Pointer: "/not~1retained", Reason: "opaque"}}}
	e := policy.Result{Scope: policy.Scope, Decision: policy.Indeterminate, Unsupported: []policy.Issue{{Pointer: "/a\n\u202e", Reason: "\x1b[31m\t\"reason\""}, {Pointer: "/a\n\u202e", Reason: "second"}}}
	r := result(check.Indeterminate, check.Counts{Checked: 1, Indeterminate: 1}, row("/0", prod, check.CandidateIndeterminate, true, e))
	text := render(t, p, r)
	contains(t, text, `policy "/a\n\u202e" reason="\x1b[31m\t\"reason\""`)
	if strings.Index(text, `reason="second"`) < strings.Index(text, `reason="\x1b`) {
		t.Fatal("issue ordering changed")
	}
}

func TestDeterminismAndObjectOrder(t *testing.T) {
	p, r := mixed()
	want := render(t, p, r)
	before, _ := json.Marshal(struct {
		P policy.Policy
		R check.Result
	}{p, r})
	for i := 0; i < 50; i++ {
		if got := render(t, p, r); got != want {
			t.Fatal("repeated output changed")
		}
	}
	after, _ := json.Marshal(struct {
		P policy.Policy
		R check.Result
	}{p, r})
	if string(before) != string(after) {
		t.Fatal("renderer modified its input")
	}
	p1, r1 := fixtureResult(t, "org-wildcard-stringlike.json", "prod-main.json", "prod-and-experimental.json")
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "policies", "org-wildcard-stringlike.json"))
	if err != nil {
		t.Fatal(err)
	}
	var object any
	if err := json.Unmarshal(data, &object); err != nil {
		t.Fatal(err)
	}
	reordered, _ := json.Marshal(object)
	p2, err := policy.ParsePolicy(reordered)
	if err != nil {
		t.Fatal(err)
	}
	if got := render(t, p2, r1); got != render(t, p1, r1) {
		t.Fatal("object key order changed report")
	}
	st0, st1 := statement("/Statement/0", "Allow", prod, "StringEquals"), statement("/Statement/1", "Allow", experimental, "StringEquals")
	e := policy.Result{Scope: policy.Scope, Decision: policy.MatchesTrust, Resolution: policy.AllowMatch, Statements: []policy.StatementResult{recorded(st0, false, false), recorded(st1, true, true)}}
	r1 = result(check.ViolationsFound, check.Counts{Checked: 1, Violations: 1}, violation("/0", experimental, e, "/Statement/1"))
	text := render(t, policy.Policy{Statements: []policy.Statement{st0, st1}}, r1)
	contains(t, text, `allowed_by: policy "/Statement/1"`)
	absent(t, text, `policy "/Statement/0":`)
	st0, st1 = statement("/Statement/0", "Allow", experimental, "StringEquals"), statement("/Statement/1", "Allow", prod, "StringEquals")
	e.Statements = []policy.StatementResult{recorded(st0, true, true), recorded(st1, false, false)}
	r1.Candidates[0] = violation("/0", experimental, e, "/Statement/0")
	contains(t, render(t, policy.Policy{Statements: []policy.Statement{st0, st1}}, r1), `allowed_by: policy "/Statement/0"`)
}

func TestInconsistentEvidence(t *testing.T) {
	mutations := []struct {
		name   string
		change func(*policy.Policy, *check.Result)
	}{
		{"missing statement", func(p *policy.Policy, r *check.Result) { p.Statements[0].Pointer = "/elsewhere" }},
		{"missing provider", func(p *policy.Policy, r *check.Result) { r.Candidates[1].Evaluation.Checks[0].Pointer = "/bad" }},
		{"missing clause", func(p *policy.Policy, r *check.Result) { r.Candidates[1].Evaluation.Checks[2].Pointer = "/bad" }},
		{"incomplete checks", func(p *policy.Policy, r *check.Result) {
			r.Candidates[1].Evaluation.Checks = r.Candidates[1].Evaluation.Checks[:2]
		}},
		{"wrong policy effect", func(p *policy.Policy, r *check.Result) { p.Statements[0].Effect = "Deny" }},
		{"wrong recorded effect", func(p *policy.Policy, r *check.Result) { r.Candidates[1].Evaluation.Effect = "Deny" }},
		{"empty responsible list", func(p *policy.Policy, r *check.Result) { r.Candidates[1].Violation.AllowedBy = nil }},
		{"wrong responsible pointer", func(p *policy.Policy, r *check.Result) { r.Candidates[1].Violation.AllowedBy = []string{"/bad"} }},
		{"wrong field", func(p *policy.Policy, r *check.Result) { r.Candidates[1].Evaluation.Checks[2].Field = "aud" }},
		{"wrong operator", func(p *policy.Policy, r *check.Result) {
			r.Candidates[1].Evaluation.Checks[2].Operator = "StringEquals"
		}},
		{"unsafe operator", func(p *policy.Policy, r *check.Result) {
			p.Statements[0].Clauses[1].Operator = "StringLike\n"
			r.Candidates[1].Evaluation.Checks[2].Operator = "StringLike\n"
		}},
		{"scalar missing value", func(p *policy.Policy, r *check.Result) { p.Statements[0].Clauses[1].Values = nil }},
		{"scalar wrong value pointer", func(p *policy.Policy, r *check.Result) { p.Statements[0].Clauses[1].Values[0].Pointer = "/bad" }},
		{"unknown status", func(p *policy.Policy, r *check.Result) { r.Status = "evil\n" }},
		{"unknown row status", func(p *policy.Policy, r *check.Result) { r.Candidates[1].Status = "evil\n" }},
		{"unknown resolution", func(p *policy.Policy, r *check.Result) { r.Candidates[1].Evaluation.Resolution = "evil\n" }},
		{"wrong role", func(p *policy.Policy, r *check.Result) { r.Candidates[1].Violation.RoleArn = "another role" }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			p, r := broad()
			// Detach shared flat check slices before testing later-row failures.
			r.Candidates[1].Evaluation.Checks = slices.Clone(r.Candidates[1].Evaluation.Checks)
			tc.change(&p, &r)
			data, err := CheckText(p, r, labels)
			if err == nil || data != nil {
				t.Fatalf("expected nil output and reporting error, got %q / %v", data, err)
			}
		})
	}
	for _, change := range []func(*policy.Policy, *check.Result){
		func(p *policy.Policy, r *check.Result) { r.Candidates[0].Evaluation.DeniedBy = nil },
		func(p *policy.Policy, r *check.Result) { p.Statements = p.Statements[1:] },
		func(p *policy.Policy, r *check.Result) { p.Statements[1].Effect = "Allow" },
	} {
		p, r := denied()
		change(&p, &r)
		data, err := CheckText(p, r, labels)
		if data != nil || err == nil {
			t.Fatal("inconsistent denial accepted")
		}
	}
	for _, mode := range []string{"missing", "pointer", "extra"} {
		p, r := broad()
		cl := &p.Statements[0].Clauses[1]
		cl.Array = true
		cl.Values[0].Pointer += "/0"
		r.Candidates[1].Evaluation.Checks = slices.Clone(r.Candidates[1].Evaluation.Checks)
		if mode != "missing" {
			r.Candidates[1].Evaluation.Checks[2].Alternatives = []policy.AlternativeCheck{{Pointer: "/bad", Match: true}}
		}
		if mode == "extra" {
			r.Candidates[1].Evaluation.Checks[2].Alternatives = append(r.Candidates[1].Evaluation.Checks[2].Alternatives, policy.AlternativeCheck{})
		}
		data, err := CheckText(p, r, labels)
		if data != nil || err == nil {
			t.Fatal("incomplete alternative accepted")
		}
	}
	// Missing one of two recorded matching Allows must not produce an incomplete proof.
	p, r := broad()
	st := statement("/Statement/1", "Allow", experimental, "StringEquals")
	p.Statements = append(p.Statements, st)
	r.Candidates = r.Candidates[1:]
	r.Counts = check.Counts{Checked: 1, Violations: 1}
	r.Candidates[0].Evaluation = policy.Result{Scope: policy.Scope, Decision: policy.MatchesTrust, Resolution: policy.AllowMatch, Statements: []policy.StatementResult{recorded(p.Statements[0], true, true), recorded(st, true, true)}}
	data, err := CheckText(p, r, labels)
	if data != nil || err == nil {
		t.Fatal("incomplete allowed_by accepted")
	}
}

func TestInputModelsRemainIndependent(t *testing.T) {
	p, r := broad()
	clone := r.Candidates[1].Identity
	clone.Aud = "different"
	r.Candidates = append(r.Candidates, r.Candidates[1])
	r.Candidates[2].Pointer = "/2"
	r.Candidates[2].Identity = clone
	r.Counts = check.Counts{Checked: 3, ApprovedAccess: 1, Violations: 2}
	text := render(t, p, r)
	contains(t, text, `candidate "/1": status=violation approved=false`, `candidate "/2": status=violation approved=false`, `aud: "different"`)
	if !reflect.DeepEqual(r.Candidates[1].Identity, policy.Identity{ProviderArn: provider, Aud: audience, Sub: experimental}) {
		t.Fatal("identity changed")
	}
}
