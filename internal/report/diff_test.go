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
	"github.com/changkevin51/ghostid/internal/diff"
	"github.com/changkevin51/ghostid/internal/policy"
)

var diffLabels = diff.Sources{BeforePolicy: "before.json", AfterPolicy: "after.json", Contract: "contract.json", Identities: "candidates.json"}

func diffExample(name string) (policy.Policy, policy.Policy, diff.Result) {
	b := statement("/Statement/0", "Allow", prod, "StringEquals")
	a := statement("/Statement/0", "Allow", experimental, "StringEquals")
	negative := flat(b, policy.DoesNotMatchTrust, policy.NoAllowMatch, false)
	positive := flat(a, policy.MatchesTrust, policy.AllowMatch, true)
	before := result(check.NoViolations, check.Counts{Checked: 1, NotAdmitted: 1}, row("/0", experimental, check.NotAdmitted, false, negative))
	after := result(check.ViolationsFound, check.Counts{Checked: 1, Violations: 1}, violation("/0", experimental, positive, "/Statement/0"))
	r := diff.Result{Version: 1, Status: diff.NewViolationsFound, Scope: "supplied_candidates", RoleArn: role, Sources: diffLabels,
		Counts:  diff.Counts{Compared: 1, AccessAdded: 1, NewViolations: 1},
		Changes: []diff.Change{{Pointer: "/0", Identity: policy.Identity{ProviderArn: provider, Aud: audience, Sub: experimental}, AccessChange: diff.AccessAdded, ViolationChange: diff.NewViolation}}}
	if name == "persistent" {
		b = a
		b.Clauses = slices.Clone(a.Clauses)
		before = result(check.ViolationsFound, check.Counts{Checked: 1, Violations: 1}, violation("/0", experimental, positive, "/Statement/0"))
		r.Status = diff.NoNewViolations
		r.Counts = diff.Counts{Compared: 1, UnchangedAdmitted: 1, PersistentViolations: 1}
		r.Changes[0].AccessChange = diff.UnchangedAdmitted
		r.Changes[0].ViolationChange = diff.PersistentViolation
	}
	if name == "mixed" {
		a = statement("/Statement/0", "Allow", "repo:ghostid-lab/*:ref:refs/heads/main", "StringLike")
		positive = flat(a, policy.MatchesTrust, policy.AllowMatch, true)
		before = result(check.NoViolations, check.Counts{Checked: 2, NotAdmitted: 2},
			row("/0", experimental, check.NotAdmitted, false, negative), row("/1", unicodeSub, check.NotAdmitted, false, negative))
		incomplete := policy.Result{Scope: policy.Scope, Decision: policy.Indeterminate, Statement: "/Statement/0",
			Unsupported: []policy.Issue{{Pointer: "/Statement/0/Condition/StringLike/" + subKey, Reason: "wildcard context incomplete"}}}
		after = result(check.Indeterminate, check.Counts{Checked: 2, Violations: 1, Indeterminate: 1},
			violation("/0", experimental, positive, "/Statement/0"), row("/1", unicodeSub, check.CandidateIndeterminate, false, incomplete))
		r.Status = diff.Indeterminate
		r.Counts = diff.Counts{Compared: 2, AccessAdded: 1, Indeterminate: 1, NewViolations: 1}
		r.Changes = append(r.Changes, diff.Change{Pointer: "/1", Identity: policy.Identity{ProviderArn: provider, Aud: audience, Sub: unicodeSub}, AccessChange: diff.AccessIndeterminate, ViolationChange: diff.ViolationIndeterminate})
	}
	r.Before, r.After = before, after
	return policy.Policy{Statements: []policy.Statement{b}}, policy.Policy{Statements: []policy.Statement{a}}, r
}

func diffText(t *testing.T, b, a policy.Policy, r diff.Result) string {
	t.Helper()
	data, err := DiffText(b, a, r)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestDiffGoldenReports(t *testing.T) {
	for _, name := range []string{"new", "persistent", "mixed"} {
		t.Run(name, func(t *testing.T) {
			b, a, r := diffExample(name)
			expected, err := os.ReadFile(filepath.Join("testdata", "diff-"+name+".txt"))
			if err != nil {
				t.Fatal(err)
			}
			got := diffText(t, b, a, r)
			if got != strings.ReplaceAll(string(expected), "\r\n", "\n") {
				t.Fatalf("golden %s differs:\n%s", name, got)
			}
		})
	}
}

func TestDiffRemainingViolations(t *testing.T) {
	b, a, r := diffExample("persistent")
	text := diffText(t, b, a, r)
	contains(t, text, "status: no_new_violations_found", "new_violations=0", "persistent_violations=1",
		"after check: status=violations_found definite_violations=1",
		"summary: No new violations found among supplied candidates.",
		"remaining violations: after=1 persistent=1",
		"overall diff status: no_new_violations_found")
	if strings.Count(text, "finding: Concrete static counterexample") != 2 {
		t.Fatal("both persistent admission proofs were not retained")
	}
}

func TestDiffMixedEvidence(t *testing.T) {
	b, a, r := diffExample("mixed")
	text := diffText(t, b, a, r)
	contains(t, text, "status: indeterminate", "new_violations=1", "indeterminate=1",
		`candidate "/0": approved=false access_change=access_added violation_change=new_violation`,
		`candidate "/1": approved=false access_change=indeterminate violation_change=indeterminate`,
		"  before: status=not_admitted decision=does_not_match_trust resolution=no_allow_match",
		"  after: status=indeterminate decision=indeterminate\n",
		`unsupported: policy "/Statement/0/Condition/StringLike/`+subKey+`" reason="wildcard context incomplete"`,
		"overall diff status: indeterminate")
	absent(t, text, "decision=indeterminate resolution=")
}

func TestDiffSeparateSourcesAndRecordedBooleans(t *testing.T) {
	b, a, r := diffExample("persistent")
	b.Statements[0].Clauses[1].Values = []policy.Value{{Text: "before literal", Pointer: b.Statements[0].Clauses[1].Pointer}}
	a.Statements[0].Clauses[1].Array = true
	a.Statements[0].Clauses[1].Values = []policy.Value{
		{Text: "after first literal", Pointer: a.Statements[0].Clauses[1].Pointer + "/0"},
		{Text: "after second literal", Pointer: a.Statements[0].Clauses[1].Pointer + "/1"},
	}
	r.After.Candidates[0].Evaluation.Checks = slices.Clone(r.After.Candidates[0].Evaluation.Checks)
	r.After.Candidates[0].Evaluation.Checks[2].Alternatives = []policy.AlternativeCheck{
		{Pointer: a.Statements[0].Clauses[1].Pointer + "/0", Match: false},
		{Pointer: a.Statements[0].Clauses[1].Pointer + "/1", Match: true},
	}
	text := diffText(t, b, a, r)
	before, after, ok := strings.Cut(text, "\nafter evidence ")
	if !ok {
		t.Fatal("side boundary absent")
	}
	contains(t, before, `before evidence (policy="before.json"; policy pointers refer only to before_policy):`, `value="before literal" match=true`)
	absent(t, before, "after first literal", "after second literal")
	contains(t, after, `value="after first literal" match=false`, `value="after second literal" match=true`, "alternatives (OR)")
	absent(t, after, "before literal")
}

func TestDiffEscapingAndDeterminism(t *testing.T) {
	b, a, r := diffExample("new")
	literal := "quotes\" \\ colon: é\n\t\x1b\x7f\u200b\u202e"
	r.Sources = diff.Sources{BeforePolicy: literal, AfterPolicy: literal + " after", Contract: literal + " contract", Identities: literal + " candidates"}
	identity := policy.Identity{ProviderArn: literal, Aud: literal, Sub: literal}
	r.Before.Candidates[0].Identity, r.After.Candidates[0].Identity, r.Changes[0].Identity = identity, identity, identity
	a.Statements[0].Clauses[1].Values[0].Text = literal
	first := diffText(t, b, a, r)
	contains(t, first, "before_policy: "+strconv.QuoteToASCII(literal), "  sub: "+strconv.QuoteToASCII(literal), "value="+strconv.QuoteToASCII(literal))
	unquoted, err := strconv.Unquote(quote(literal))
	if err != nil || unquoted != literal {
		t.Fatal("escaping lost original input")
	}
	for _, ch := range first {
		if ch > 127 || ch == '\r' || ch == '\x1b' {
			t.Fatal("non-ASCII or unsafe report output")
		}
	}
	if !strings.HasSuffix(first, "\n") || strings.HasSuffix(first, "\n\n") {
		t.Fatal("final newline convention changed")
	}
	original, _ := json.Marshal(r)
	for i := 0; i < 50; i++ {
		if diffText(t, b, a, r) != first {
			t.Fatal("text varies between renders")
		}
	}
	unchanged, _ := json.Marshal(r)
	if !slices.Equal(original, unchanged) {
		t.Fatal("rendering mutated recorded evidence")
	}
}

func TestDiffKnownOneSidedViolation(t *testing.T) {
	b, a, r := diffExample("mixed")
	r.Before.Candidates[0].Status = check.CandidateIndeterminate
	r.Before.Candidates[0].Evaluation = policy.Result{Scope: policy.Scope, Decision: policy.Indeterminate, Unsupported: []policy.Issue{{Pointer: "/Statement", Reason: "before unavailable"}}}
	r.Before.Counts = check.Counts{Checked: 2, NotAdmitted: 1, Indeterminate: 1}
	r.Before.Status = check.Indeterminate
	r.Changes[0].AccessChange, r.Changes[0].ViolationChange = diff.AccessIndeterminate, diff.ViolationIndeterminate
	r.Counts = diff.Counts{Compared: 2, Indeterminate: 2}
	text := diffText(t, b, a, r)
	contains(t, text, "new_violations=0", "persistent_violations=0", "after check: status=indeterminate definite_violations=1",
		"remaining violations: after=1 persistent=0", `reason="before unavailable"`,
		"finding: Concrete static counterexample to the supplied approval contract.")
}

func TestDiffDenyAndDuplicateOrder(t *testing.T) {
	for _, files := range [][2]string{{"org-wildcard-stringlike", "org-main-except-experimental"}, {"deny-experimental", "prod-main"}} {
		load := func(name string) policy.Policy {
			data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "policies", name+".json"))
			if err != nil {
				t.Fatal(err)
			}
			p, err := policy.ParsePolicy(data)
			if err != nil {
				t.Fatal(err)
			}
			return p
		}
		b, a := load(files[0]), load(files[1])
		r, err := diff.Evaluate(b, a, check.Contract{RoleArn: role}, []check.Candidate{{Pointer: "/0", Identity: policy.Identity{ProviderArn: provider, Aud: audience, Sub: experimental}}}, diffLabels)
		if err != nil {
			t.Fatal(err)
		}
		text := diffText(t, b, a, r)
		if files[0] == "org-wildcard-stringlike" {
			contains(t, text, "access_change=access_removed violation_change=resolved_violation", "after: status=not_admitted decision=does_not_match_trust resolution=explicit_deny",
				`denied_by: policy "/Statement/1"`, `overridden_allows: policy "/Statement/0"`)
		} else {
			contains(t, text, "access_change=unchanged_not_admitted violation_change=no_violation", `denied_by: policy "/Statement"`)
		}
	}
	b, a, r := diffExample("new")
	pointers := []string{"/0", "/1", "/2", "/3", "/4", "/5", "/6", "/7", "/8", "/9", "/10", "/11"}
	br, ar, change := r.Before.Candidates[0], r.After.Candidates[0], r.Changes[0]
	r.Before.Candidates = nil
	r.After.Candidates = nil
	r.Changes = nil
	for _, at := range pointers {
		br.Pointer, ar.Pointer, change.Pointer = at, at, at
		r.Before.Candidates = append(r.Before.Candidates, br)
		r.After.Candidates = append(r.After.Candidates, ar)
		r.Changes = append(r.Changes, change)
	}
	r.Before.Counts = check.Counts{Checked: 12, NotAdmitted: 12}
	r.After.Counts = check.Counts{Checked: 12, Violations: 12}
	r.Counts = diff.Counts{Compared: 12, AccessAdded: 12, NewViolations: 12}
	text := diffText(t, b, a, r)
	end := 0
	for _, at := range pointers {
		pos := strings.Index(text[end:], "candidate "+quote(at)+": approved=")
		if pos < 0 {
			t.Fatal("duplicate candidate source order lost")
		}
		end += pos + 1
	}
}

func TestDiffTextInconsistency(t *testing.T) {
	for _, change := range []func(*policy.Policy, *diff.Result){
		func(_ *policy.Policy, r *diff.Result) { r.Counts.Compared = 0 },
		func(_ *policy.Policy, r *diff.Result) { r.Changes[0].AccessChange = "unsafe\n" },
		func(_ *policy.Policy, r *diff.Result) { r.After.Candidates[0].Evaluation.Checks[0].Pointer = "/bad" },
		func(p *policy.Policy, _ *diff.Result) { p.Statements[0].Pointer = "/bad" },
		func(p *policy.Policy, _ *diff.Result) { p.Statements[0].Clauses[1].Values = nil },
		func(_ *policy.Policy, r *diff.Result) { r.After.Candidates[0].Violation.AllowedBy = nil },
	} {
		b, a, r := diffExample("new")
		change(&a, &r)
		data, err := DiffText(b, a, r)
		if err == nil || data != nil {
			t.Fatal("inconsistent diff evidence produced partial output")
		}
	}
	b, a, r := diffExample("new")
	before := r.Before
	_ = diffText(t, b, a, r)
	if !reflect.DeepEqual(before, r.Before) {
		t.Fatal("before evidence changed")
	}
}
