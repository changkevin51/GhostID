package check

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/changkevin51/ghostid/internal/policy"
)

func fixturePolicy(t *testing.T, name string) policy.Policy {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "policies", name))
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.ParsePolicy(data)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func scalarPolicy(t *testing.T, effect, p, a, s, op string) policy.Policy {
	t.Helper()
	st := map[string]any{"Effect": effect, "Principal": map[string]any{"Federated": p}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": map[string]any{op: map[string]any{"token.actions.githubusercontent.com:aud": a, "token.actions.githubusercontent.com:sub": s}}}
	parsed, err := policy.ParsePolicy([]byte(jsonText(map[string]any{"Version": "2012-10-17", "Statement": []any{st}})))
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func analyze(t *testing.T, p policy.Policy, approved, candidates []policy.Identity) Result {
	t.Helper()
	c, err := ParseContract([]byte(contractText(approved...)))
	if err != nil {
		t.Fatal(err)
	}
	if err := BindRole(c, role); err != nil {
		t.Fatal(err)
	}
	rows, err := ParseCandidates([]byte(candidateText(candidates...)))
	if err != nil {
		t.Fatal(err)
	}
	return Evaluate(p, c, rows)
}

func wantChecks(base, op string, p, a, s bool) []policy.Check {
	return []policy.Check{
		{Field: "providerArn", Pointer: base + "/Principal/Federated", Match: p},
		{Field: "aud", Operator: op, Pointer: base + "/Condition/" + op + "/token.actions.githubusercontent.com:aud", Match: a},
		{Field: "sub", Operator: op, Pointer: base + "/Condition/" + op + "/token.actions.githubusercontent.com:sub", Match: s},
	}
}

func requireRows(t *testing.T, r Result, status Status, counts Counts, identities []policy.Identity, statuses []CandidateStatus, approved []bool) {
	t.Helper()
	if r.Status != status {
		t.Fatalf("status = %s, want %s", r.Status, status)
	}
	if r.Scope != "supplied_candidates" || r.RoleArn != role || r.Counts != counts || len(r.Candidates) != len(identities) {
		t.Fatalf("report metadata/counts = %+v, want %+v", r, counts)
	}
	if r.Counts.Checked != r.Counts.ApprovedAccess+r.Counts.Violations+r.Counts.NotAdmitted+r.Counts.Indeterminate {
		t.Fatal("counts do not sum to checked rows")
	}
	pointers := []string{"/0", "/1", "/2", "/3"}
	for i, row := range r.Candidates {
		if row.Pointer != pointers[i] || row.Identity != identities[i] || row.Approved != approved[i] || row.Status != statuses[i] {
			t.Errorf("row %d = %+v, want %s approved=%v", i, row, statuses[i], approved[i])
		}
		if row.Evaluation.Scope != "supplied_identity" || row.Evaluation.Reason == "" {
			t.Errorf("missing evaluator metadata in row %d", i)
		}
		if statuses[i] == "violation" {
			if row.Evaluation.Decision != "matches_trust" || row.Evaluation.Resolution != "allow_match" || row.Approved || row.Violation == nil {
				t.Fatalf("violation lacks positive admission proof: %+v", row)
			}
			if row.Violation.RoleArn != role || row.Violation.ContractPointer != "/approvedIdentities" || row.Violation.Reason == "" || len(row.Violation.AllowedBy) == 0 {
				t.Errorf("violation metadata = %+v", row.Violation)
			}
		} else if row.Violation != nil {
			t.Errorf("nonviolation has violation evidence: %+v", row)
		}
	}
}

func TestClassification(t *testing.T) {
	s, e, u := id(provider, audience, prod), id(provider, audience, experimental), id(provider, audience, unicodeSub)
	tests := []struct {
		name, policy         string
		approved, candidates []policy.Identity
		status               Status
		counts               Counts
		statuses             []CandidateStatus
		approvedRows         []bool
		decisions            []policy.Decision
		resolutions          []policy.Resolution
	}{
		{"narrow", "prod-main.json", []policy.Identity{s}, []policy.Identity{s, e}, "no_violations_found", Counts{Checked: 2, ApprovedAccess: 1, NotAdmitted: 1}, []CandidateStatus{"approved_access", "not_admitted"}, []bool{true, false}, []policy.Decision{"matches_trust", "does_not_match_trust"}, []policy.Resolution{"allow_match", "no_allow_match"}},
		{"broad violation", "org-wildcard-stringlike.json", []policy.Identity{s}, []policy.Identity{s, e}, "violations_found", Counts{Checked: 2, ApprovedAccess: 1, Violations: 1}, []CandidateStatus{"approved_access", "violation"}, []bool{true, false}, []policy.Decision{"matches_trust", "matches_trust"}, []policy.Resolution{"allow_match", "allow_match"}},
		{"deny correction", "org-main-except-experimental.json", []policy.Identity{s}, []policy.Identity{s, e}, "no_violations_found", Counts{Checked: 2, ApprovedAccess: 1, NotAdmitted: 1}, []CandidateStatus{"approved_access", "not_admitted"}, []bool{true, false}, []policy.Decision{"matches_trust", "does_not_match_trust"}, []policy.Resolution{"allow_match", "explicit_deny"}},
		{"approved denied", "org-main-except-experimental.json", []policy.Identity{s, e}, []policy.Identity{s, e}, "no_violations_found", Counts{Checked: 2, ApprovedAccess: 1, NotAdmitted: 1}, []CandidateStatus{"approved_access", "not_admitted"}, []bool{true, true}, []policy.Decision{"matches_trust", "does_not_match_trust"}, []policy.Resolution{"allow_match", "explicit_deny"}},
		{"approved nonmatching", "prod-main.json", []policy.Identity{s, e}, []policy.Identity{e}, "no_violations_found", Counts{Checked: 1, NotAdmitted: 1}, []CandidateStatus{"not_admitted"}, []bool{true}, []policy.Decision{"does_not_match_trust"}, []policy.Resolution{"no_allow_match"}},
		{"unsupported", "stringnotlike.json", []policy.Identity{s}, []policy.Identity{s, e}, "indeterminate", Counts{Checked: 2, Indeterminate: 2}, []CandidateStatus{"indeterminate", "indeterminate"}, []bool{true, false}, []policy.Decision{"indeterminate", "indeterminate"}, []policy.Resolution{"", ""}},
		{"approved Unicode indeterminate", "org-wildcard-stringlike.json", []policy.Identity{u}, []policy.Identity{u}, "indeterminate", Counts{Checked: 1, Indeterminate: 1}, []CandidateStatus{"indeterminate"}, []bool{true}, []policy.Decision{"indeterminate"}, []policy.Resolution{""}},
		{"mixed violation and indeterminate", "org-wildcard-stringlike.json", []policy.Identity{s}, []policy.Identity{e, u}, "indeterminate", Counts{Checked: 2, Violations: 1, Indeterminate: 1}, []CandidateStatus{"violation", "indeterminate"}, []bool{false, false}, []policy.Decision{"matches_trust", "indeterminate"}, []policy.Resolution{"allow_match", ""}},
		{"supported and indeterminate", "org-wildcard-stringlike.json", []policy.Identity{s}, []policy.Identity{s, u}, "indeterminate", Counts{Checked: 2, ApprovedAccess: 1, Indeterminate: 1}, []CandidateStatus{"approved_access", "indeterminate"}, []bool{true, false}, []policy.Decision{"matches_trust", "indeterminate"}, []policy.Resolution{"allow_match", ""}},
		{"empty approvals admitted", "org-wildcard-stringlike.json", nil, []policy.Identity{s, e}, "violations_found", Counts{Checked: 2, Violations: 2}, []CandidateStatus{"violation", "violation"}, []bool{false, false}, []policy.Decision{"matches_trust", "matches_trust"}, []policy.Resolution{"allow_match", "allow_match"}},
		{"empty approvals not admitted", "prod-main.json", nil, []policy.Identity{e}, "no_violations_found", Counts{Checked: 1, NotAdmitted: 1}, []CandidateStatus{"not_admitted"}, []bool{false}, []policy.Decision{"does_not_match_trust"}, []policy.Resolution{"no_allow_match"}},
		{"widened boundary", "org-wildcard-stringlike.json", []policy.Identity{s, e}, []policy.Identity{s, e}, "no_violations_found", Counts{Checked: 2, ApprovedAccess: 2}, []CandidateStatus{"approved_access", "approved_access"}, []bool{true, true}, []policy.Decision{"matches_trust", "matches_trust"}, []policy.Resolution{"allow_match", "allow_match"}},
		{"duplicate approved", "org-wildcard-stringlike.json", []policy.Identity{s, s}, []policy.Identity{s, e}, "violations_found", Counts{Checked: 2, ApprovedAccess: 1, Violations: 1}, []CandidateStatus{"approved_access", "violation"}, []bool{true, false}, []policy.Decision{"matches_trust", "matches_trust"}, []policy.Resolution{"allow_match", "allow_match"}},
		{"duplicate candidates", "org-wildcard-stringlike.json", []policy.Identity{s}, []policy.Identity{s, e, e}, "violations_found", Counts{Checked: 3, ApprovedAccess: 1, Violations: 2}, []CandidateStatus{"approved_access", "violation", "violation"}, []bool{true, false, false}, []policy.Decision{"matches_trust", "matches_trust", "matches_trust"}, []policy.Resolution{"allow_match", "allow_match", "allow_match"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := analyze(t, fixturePolicy(t, tt.policy), tt.approved, tt.candidates)
			requireRows(t, r, tt.status, tt.counts, tt.candidates, tt.statuses, tt.approvedRows)
			for i, row := range r.Candidates {
				if row.Evaluation.Decision != tt.decisions[i] || row.Evaluation.Resolution != tt.resolutions[i] {
					t.Errorf("row %d decision/resolution = %s/%s, want %s/%s", i, row.Evaluation.Decision, row.Evaluation.Resolution, tt.decisions[i], tt.resolutions[i])
				}
				if row.Violation != nil && !slices.Equal(row.Violation.AllowedBy, []string{"/Statement/0"}) {
					t.Errorf("allowed_by = %q", row.Violation.AllowedBy)
				}
				if tt.resolutions[i] == "explicit_deny" && !slices.Equal(row.Evaluation.DeniedBy, []string{"/Statement/1"}) {
					t.Errorf("denied_by = %q", row.Evaluation.DeniedBy)
				}
				if tt.decisions[i] == "indeterminate" && (len(row.Evaluation.Unsupported) == 0 || row.Evaluation.Checks != nil || row.Evaluation.Statements != nil || row.Evaluation.Effect != "" || row.Evaluation.DeniedBy != nil) {
					t.Errorf("indeterminate evidence = %+v", row.Evaluation)
				}
			}
		})
	}
}

func TestExactTupleApproval(t *testing.T) {
	s := id(provider, audience, prod)
	for _, tt := range []struct {
		name                string
		approved, candidate policy.Identity
		op                  string
		wantApproved        bool
	}{
		{"exact", s, s, "StringEquals", true},
		{"provider only", s, id(strings.Replace(provider, "123456789012", "210987654321", 1), audience, prod), "StringEquals", false},
		{"audience only", s, id(provider, "https://github.com/ghostid-lab", prod), "StringEquals", false},
		{"subject only", s, id(provider, audience, experimental), "StringEquals", false},
		{"audience case", s, id(provider, "STS.amazonaws.com", prod), "StringEquals", false},
		{"subject case", s, id(provider, audience, strings.Replace(prod, "ghostid-lab", "GhostID-Lab", 1)), "StringEquals", false},
		{"audience whitespace", s, id(provider, audience+" ", prod), "StringEquals", false},
		{"subject whitespace", s, id(provider, audience, prod+" "), "StringEquals", false},
		{"provider whitespace", id(provider+" ", audience, prod), s, "StringEquals", false},
		{"provider case", id(strings.Replace(provider, "github", "GitHub", 1), audience, prod), s, "StringEquals", false},
		{"subject wildcard literal", id(provider, audience, "repo:ghostid-lab/*"), s, "StringEquals", false},
		{"audience wildcard literal", id(provider, "*", prod), s, "StringEquals", false},
		{"matching wildcard text literal", id(provider, "*", "?"), id(provider, "*", "?"), "StringEquals", true},
		{"Unicode exact", id(provider, "stś", unicodeSub), id(provider, "stś", unicodeSub), "StringLike", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := scalarPolicy(t, "Allow", tt.candidate.ProviderArn, tt.candidate.Aud, tt.candidate.Sub, tt.op)
			r := analyze(t, p, []policy.Identity{tt.approved}, []policy.Identity{tt.candidate})
			status, counts, rowStatus := Status("violations_found"), Counts{Checked: 1, Violations: 1}, CandidateStatus("violation")
			if tt.wantApproved {
				status, counts, rowStatus = "no_violations_found", Counts{Checked: 1, ApprovedAccess: 1}, "approved_access"
			}
			requireRows(t, r, status, counts, []policy.Identity{tt.candidate}, []CandidateStatus{rowStatus}, []bool{tt.wantApproved})
			if !reflect.DeepEqual(r.Candidates[0].Evaluation.Checks, wantChecks("/Statement/0", tt.op, true, true, true)) {
				t.Errorf("checks = %+v", r.Candidates[0].Evaluation.Checks)
			}
		})
	}
	for _, delimiter := range []string{"|", ":", "\x00", "\x1f", "\n"} {
		approved, candidate := id(provider, "a"+delimiter+"b", "c"), id(provider, "a", "b"+delimiter+"c")
		p := scalarPolicy(t, "Allow", provider, "*", "*", "StringLike")
		r := analyze(t, p, []policy.Identity{approved}, []policy.Identity{candidate})
		requireRows(t, r, "violations_found", Counts{Checked: 1, Violations: 1}, []policy.Identity{candidate}, []CandidateStatus{"violation"}, []bool{false})
	}
}

func TestPolicyEvidence(t *testing.T) {
	e := id(provider, audience, experimental)
	r := analyze(t, fixturePolicy(t, "prod-or-experimental.json"), nil, []policy.Identity{e})
	requireRows(t, r, "violations_found", Counts{Checked: 1, Violations: 1}, []policy.Identity{e}, []CandidateStatus{"violation"}, []bool{false})
	if !slices.Equal(r.Candidates[0].Violation.AllowedBy, []string{"/Statement/1"}) {
		t.Errorf("allowed_by = %q", r.Candidates[0].Violation.AllowedBy)
	}
	want := []policy.StatementResult{
		{Statement: "/Statement/0", Effect: "Allow", Match: false, Checks: wantChecks("/Statement/0", "StringEquals", true, true, false)},
		{Statement: "/Statement/1", Effect: "Allow", Match: true, Checks: wantChecks("/Statement/1", "StringEquals", true, true, true)},
	}
	if !reflect.DeepEqual(r.Candidates[0].Evaluation.Statements, want) {
		t.Errorf("groups = %+v, want %+v", r.Candidates[0].Evaluation.Statements, want)
	}
	release := id(provider, audience, "repo:ghostid-lab/production-deploy:ref:refs/heads/release")
	r = analyze(t, fixturePolicy(t, "prod-main-release.json"), nil, []policy.Identity{release})
	at := "/Statement/0/Condition/StringEquals/token.actions.githubusercontent.com:sub"
	checks := wantChecks("/Statement/0", "StringEquals", true, true, true)
	checks[2].Alternatives = []policy.AlternativeCheck{{Pointer: at + "/0", Match: false}, {Pointer: at + "/1", Match: true}}
	if !reflect.DeepEqual(r.Candidates[0].Evaluation.Checks, checks) || !slices.Equal(r.Candidates[0].Violation.AllowedBy, []string{"/Statement/0"}) {
		t.Errorf("array evidence = %+v", r.Candidates[0])
	}
	// Every matching Allow location is retained in numeric source order.
	base := `{"Effect":"Allow","Principal":{"Federated":"` + provider + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"` + audience + `","token.actions.githubusercontent.com:sub":"`
	items := make([]string, 12)
	for i := range items {
		items[i] = base + prod + `"}}}`
	}
	items[2], items[10] = base+experimental+`"}}}`, base+experimental+`"}}}`
	p, err := policy.ParsePolicy([]byte(`{"Version":"2012-10-17","Statement":[` + strings.Join(items, ",") + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	r = analyze(t, p, nil, []policy.Identity{e})
	if !slices.Equal(r.Candidates[0].Violation.AllowedBy, []string{"/Statement/2", "/Statement/10"}) || len(r.Candidates[0].Evaluation.Statements) != 12 {
		t.Errorf("evidence = %+v", r.Candidates[0])
	}
}

func TestOrderAndApprovalProperties(t *testing.T) {
	s, e, u := id(provider, audience, prod), id(provider, audience, experimental), id(provider, audience, unicodeSub)
	p := fixturePolicy(t, "org-wildcard-stringlike.json")
	for _, tt := range []struct {
		approved []policy.Identity
		status   Status
		counts   Counts
	}{
		{nil, "violations_found", Counts{Checked: 2, Violations: 2}},
		{[]policy.Identity{s}, "violations_found", Counts{Checked: 2, ApprovedAccess: 1, Violations: 1}},
		{[]policy.Identity{s, e}, "no_violations_found", Counts{Checked: 2, ApprovedAccess: 2}},
		{[]policy.Identity{s, s}, "violations_found", Counts{Checked: 2, ApprovedAccess: 1, Violations: 1}},
		{[]policy.Identity{s, e, s, e}, "no_violations_found", Counts{Checked: 2, ApprovedAccess: 2}},
	} {
		r := analyze(t, p, tt.approved, []policy.Identity{s, e})
		if r.Status != tt.status || r.Counts != tt.counts {
			t.Errorf("boundary result = %s %+v, want %s %+v", r.Status, r.Counts, tt.status, tt.counts)
		}
	}
	for _, tt := range []struct {
		approved []policy.Identity
		counts   Counts
	}{
		{nil, Counts{Checked: 2, Violations: 1, Indeterminate: 1}},
		{[]policy.Identity{u}, Counts{Checked: 2, Violations: 1, Indeterminate: 1}},
		{[]policy.Identity{e, u}, Counts{Checked: 2, ApprovedAccess: 1, Indeterminate: 1}},
	} {
		for _, rows := range [][]policy.Identity{{e, u}, {u, e}} {
			r := analyze(t, p, tt.approved, rows)
			if r.Status != "indeterminate" || r.Counts != tt.counts || r.Candidates[0].Pointer != "/0" || r.Candidates[1].Pointer != "/1" {
				t.Errorf("mixed permutation result = %+v", r)
			}
		}
	}
	for _, tt := range []struct {
		rows     []policy.Identity
		statuses []CandidateStatus
		approved []bool
	}{
		{[]policy.Identity{s, e, e}, []CandidateStatus{"approved_access", "violation", "violation"}, []bool{true, false, false}},
		{[]policy.Identity{e, s, e}, []CandidateStatus{"violation", "approved_access", "violation"}, []bool{false, true, false}},
		{[]policy.Identity{e, e, s}, []CandidateStatus{"violation", "violation", "approved_access"}, []bool{false, false, true}},
	} {
		requireRows(t, analyze(t, p, []policy.Identity{s}, tt.rows), "violations_found", Counts{Checked: 3, ApprovedAccess: 1, Violations: 2}, tt.rows, tt.statuses, tt.approved)
	}
}

func TestDeterministicOutput(t *testing.T) {
	ordered := contractText(id(provider, audience, prod))
	reordered := `{"version":1,"roleArn":"` + role + `","approvedIdentities":[{"sub":"` + prod + `","aud":"` + audience + `","providerArn":"` + provider + `"}]}`
	rowsText := candidateText(id(provider, audience, prod), id(provider, audience, experimental))
	rowsReordered := `[{"sub":"` + prod + `","aud":"` + audience + `","providerArn":"` + provider + `"},{"sub":"` + experimental + `","aud":"` + audience + `","providerArn":"` + provider + `"}]`
	p := fixturePolicy(t, "org-wildcard-stringlike.json")
	var first []byte
	for _, data := range []struct{ contract, rows string }{{ordered, rowsText}, {reordered, rowsReordered}} {
		c, err := ParseContract([]byte(data.contract))
		if err != nil {
			t.Fatal(err)
		}
		rows, err := ParseCandidates([]byte(data.rows))
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 50; i++ {
			r := Evaluate(p, c, rows)
			if r.Status != "violations_found" || r.Counts != (Counts{Checked: 2, ApprovedAccess: 1, Violations: 1}) {
				t.Fatalf("result = %+v", r)
			}
			b, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			if first == nil {
				first = b
			} else if string(first) != string(b) {
				t.Fatal("output changed with identical input or object key order")
			}
		}
	}
}

func TestNumericCandidateOrder(t *testing.T) {
	ids := make([]policy.Identity, 12)
	for i := range ids {
		ids[i] = id(provider, audience, "repo:ghostid-lab/repo-"+strconv.Itoa(i)+":ref:refs/heads/main")
	}
	r := analyze(t, fixturePolicy(t, "org-wildcard-stringlike.json"), nil, ids)
	pointers := []string{"/0", "/1", "/2", "/3", "/4", "/5", "/6", "/7", "/8", "/9", "/10", "/11"}
	if r.Status != "violations_found" || r.Counts != (Counts{Checked: 12, Violations: 12}) || len(r.Candidates) != 12 {
		t.Fatalf("result = %+v", r)
	}
	for i, row := range r.Candidates {
		if row.Pointer != pointers[i] || row.Identity != ids[i] || row.Status != "violation" || row.Approved || row.Violation == nil || !slices.Equal(row.Violation.AllowedBy, []string{"/Statement/0"}) {
			t.Errorf("row %d = %+v", i, row)
		}
	}
}
