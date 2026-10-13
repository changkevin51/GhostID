package diff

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
	role         = "arn:aws:iam::123456789012:role/production-deploy"
	provider     = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
	audience     = "sts.amazonaws.com"
	prod         = "repo:ghostid-lab/production-deploy:ref:refs/heads/main"
	experimental = "repo:ghostid-lab/experimental:ref:refs/heads/main"
	release      = "repo:ghostid-lab/production-deploy:ref:refs/heads/release"
	unicodeSub   = "repo:ghostid-lab/production-deploy:ref:refs/heads/déploiement"
)

var sources = Sources{BeforePolicy: "before.json", AfterPolicy: "after.json", Contract: "contract.json", Identities: "candidates.json"}

func id(sub string) policy.Identity {
	return policy.Identity{ProviderArn: provider, Aud: audience, Sub: sub}
}

func fixture(t *testing.T, name string) policy.Policy {
	t.Helper()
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

func rows(ids ...policy.Identity) []check.Candidate {
	var candidates []check.Candidate
	for i, identity := range ids {
		candidates = append(candidates, check.Candidate{Pointer: "/" + strconv.Itoa(i), Identity: identity})
	}
	return candidates
}

func evaluate(t *testing.T, before, after string, approved []policy.Identity, ids ...policy.Identity) Result {
	t.Helper()
	r, err := Evaluate(fixture(t, before), fixture(t, after), check.Contract{RoleArn: role, Approved: approved}, rows(ids...), sources)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func require(t *testing.T, r Result, status Status, counts Counts, changes []Change) {
	t.Helper()
	if r.Status != status || r.Counts != counts {
		t.Fatalf("comparison status/counts = %s %+v, want %s %+v", r.Status, r.Counts, status, counts)
	}
	if !reflect.DeepEqual(r.Changes, changes) {
		t.Fatalf("transitions = %+v, want %+v", r.Changes, changes)
	}
	if r.Version != 1 || r.Scope != "supplied_candidates" || r.RoleArn != role || r.Sources != sources {
		t.Fatal("comparison metadata changed")
	}
	if r.Counts.AccessAdded+r.Counts.AccessRemoved+r.Counts.UnchangedAdmitted+r.Counts.UnchangedNotAdmitted+r.Counts.Indeterminate != r.Counts.Compared ||
		r.Counts.NewViolations+r.Counts.ResolvedViolations+r.Counts.PersistentViolations+r.Counts.NoViolation+r.Counts.Indeterminate != r.Counts.Compared {
		t.Fatal("transition counts do not partition occurrences")
	}
	if err := Validate(r); err != nil {
		t.Fatal(err)
	}
}

func TestTransitionTable(t *testing.T) {
	for _, tc := range []struct {
		before, after string
		approved      bool
		access        AccessChange
		violation     ViolationChange
		status        Status
		counts        Counts
	}{
		{"prod-main", "org-wildcard-stringlike", false, AccessAdded, NewViolation, NewViolationsFound, Counts{Compared: 1, AccessAdded: 1, NewViolations: 1}},
		{"org-wildcard-stringlike", "prod-main", false, AccessRemoved, ResolvedViolation, NoNewViolations, Counts{Compared: 1, AccessRemoved: 1, ResolvedViolations: 1}},
		{"org-wildcard-stringlike", "org-wildcard-stringlike", false, UnchangedAdmitted, PersistentViolation, NoNewViolations, Counts{Compared: 1, UnchangedAdmitted: 1, PersistentViolations: 1}},
		{"prod-main", "prod-main", false, UnchangedNotAdmitted, NoViolation, NoNewViolations, Counts{Compared: 1, UnchangedNotAdmitted: 1, NoViolation: 1}},
		{"prod-main", "org-wildcard-stringlike", true, AccessAdded, NoViolation, NoNewViolations, Counts{Compared: 1, AccessAdded: 1, NoViolation: 1}},
		{"org-wildcard-stringlike", "prod-main", true, AccessRemoved, NoViolation, NoNewViolations, Counts{Compared: 1, AccessRemoved: 1, NoViolation: 1}},
		{"org-wildcard-stringlike", "org-wildcard-stringlike", true, UnchangedAdmitted, NoViolation, NoNewViolations, Counts{Compared: 1, UnchangedAdmitted: 1, NoViolation: 1}},
		{"prod-main", "prod-main", true, UnchangedNotAdmitted, NoViolation, NoNewViolations, Counts{Compared: 1, UnchangedNotAdmitted: 1, NoViolation: 1}},
	} {
		t.Run(tc.before+"/"+tc.after+"/"+strconv.FormatBool(tc.approved), func(t *testing.T) {
			approved := []policy.Identity{id(prod)}
			if tc.approved {
				approved = append(approved, id(experimental))
			}
			r := evaluate(t, tc.before, tc.after, approved, id(experimental))
			require(t, r, tc.status, tc.counts, []Change{{Pointer: "/0", Identity: id(experimental), Approved: tc.approved, AccessChange: tc.access, ViolationChange: tc.violation}})
		})
	}
}

func TestPersistentViolation(t *testing.T) {
	r := evaluate(t, "org-wildcard-stringlike", "org-wildcard-stringlike", []policy.Identity{id(prod)}, id(prod), id(experimental))
	require(t, r, NoNewViolations, Counts{Compared: 2, UnchangedAdmitted: 2, PersistentViolations: 1, NoViolation: 1}, []Change{
		{Pointer: "/0", Identity: id(prod), Approved: true, AccessChange: UnchangedAdmitted, ViolationChange: NoViolation},
		{Pointer: "/1", Identity: id(experimental), AccessChange: UnchangedAdmitted, ViolationChange: PersistentViolation},
	})
	if r.Before.Status != check.ViolationsFound || r.After.Status != check.ViolationsFound || r.After.Counts.Violations != 1 {
		t.Fatal("persistent after-policy violation disappeared")
	}
	for _, side := range []check.Result{r.Before, r.After} {
		if !slices.Equal(side.Candidates[1].Violation.AllowedBy, []string{"/Statement/0"}) {
			t.Fatal("admission proof lost")
		}
	}
}

func TestIndeterminateTransitions(t *testing.T) {
	for _, pair := range [][2]string{
		{"stringnotlike", "prod-main"}, {"stringnotlike", "org-wildcard-stringlike"},
		{"prod-main", "stringnotlike"}, {"org-wildcard-stringlike", "stringnotlike"}, {"stringnotlike", "stringnotlike"},
	} {
		for _, approved := range []bool{false, true} {
			t.Run(strings.Join(pair[:], "/")+"/"+strconv.FormatBool(approved), func(t *testing.T) {
				set := []policy.Identity{id(prod)}
				if approved {
					set = append(set, id(experimental))
				}
				r := evaluate(t, pair[0], pair[1], set, id(experimental))
				require(t, r, Indeterminate, Counts{Compared: 1, Indeterminate: 1}, []Change{{Pointer: "/0", Identity: id(experimental), Approved: approved, AccessChange: AccessIndeterminate, ViolationChange: ViolationIndeterminate}})
				if !approved && pair[0] == "org-wildcard-stringlike" && r.Before.Candidates[0].Violation == nil {
					t.Fatal("known before violation lost")
				}
				if !approved && pair[1] == "org-wildcard-stringlike" && r.After.Candidates[0].Violation == nil {
					t.Fatal("known after violation lost")
				}
			})
		}
	}
	r := evaluate(t, "prod-main", "org-wildcard-stringlike", []policy.Identity{id(prod)}, id(prod), id(unicodeSub), id(experimental))
	require(t, r, Indeterminate, Counts{Compared: 3, AccessAdded: 1, UnchangedAdmitted: 1, Indeterminate: 1, NewViolations: 1, NoViolation: 1}, []Change{
		{Pointer: "/0", Identity: id(prod), Approved: true, AccessChange: UnchangedAdmitted, ViolationChange: NoViolation},
		{Pointer: "/1", Identity: id(unicodeSub), AccessChange: AccessIndeterminate, ViolationChange: ViolationIndeterminate},
		{Pointer: "/2", Identity: id(experimental), AccessChange: AccessAdded, ViolationChange: NewViolation},
	})
	if r.Before.Counts != (check.Counts{Checked: 3, ApprovedAccess: 1, NotAdmitted: 2}) || r.After.Counts != (check.Counts{Checked: 3, ApprovedAccess: 1, Violations: 1, Indeterminate: 1}) {
		t.Fatal("mixed checker results changed")
	}
}

func TestDuplicateOccurrences(t *testing.T) {
	r := evaluate(t, "prod-main", "org-wildcard-stringlike", []policy.Identity{id(prod)}, id(prod), id(experimental), id(experimental))
	require(t, r, NewViolationsFound, Counts{Compared: 3, AccessAdded: 2, UnchangedAdmitted: 1, NewViolations: 2, NoViolation: 1}, []Change{
		{Pointer: "/0", Identity: id(prod), Approved: true, AccessChange: UnchangedAdmitted, ViolationChange: NoViolation},
		{Pointer: "/1", Identity: id(experimental), AccessChange: AccessAdded, ViolationChange: NewViolation},
		{Pointer: "/2", Identity: id(experimental), AccessChange: AccessAdded, ViolationChange: NewViolation},
	})
	ids := []policy.Identity{id(prod), id(prod), id(experimental), id(prod), id(prod), id(prod), id(prod), id(prod), id(prod), id(prod), id(experimental), id(prod)}
	twelve := evaluate(t, "prod-main", "org-wildcard-stringlike", []policy.Identity{id(prod)}, ids...)
	pointers := []string{"/0", "/1", "/2", "/3", "/4", "/5", "/6", "/7", "/8", "/9", "/10", "/11"}
	if twelve.Counts != (Counts{Compared: 12, AccessAdded: 2, UnchangedAdmitted: 10, NewViolations: 2, NoViolation: 10}) {
		t.Fatal("numeric occurrence counts changed")
	}
	for i, at := range pointers {
		if twelve.Changes[i].Pointer != at || twelve.Changes[i].Identity != ids[i] {
			t.Fatal("numeric source order changed")
		}
		want := NoViolation
		if i == 2 || i == 10 {
			want = NewViolation
		}
		if twelve.Changes[i].ViolationChange != want {
			t.Fatal("duplicate occurrence classification changed")
		}
	}
}

func TestDenyResolutionAndEvidence(t *testing.T) {
	r := evaluate(t, "org-wildcard-stringlike", "org-main-except-experimental", []policy.Identity{id(prod)}, id(prod), id(experimental))
	require(t, r, NoNewViolations, Counts{Compared: 2, AccessRemoved: 1, UnchangedAdmitted: 1, ResolvedViolations: 1, NoViolation: 1}, []Change{
		{Pointer: "/0", Identity: id(prod), Approved: true, AccessChange: UnchangedAdmitted, ViolationChange: NoViolation},
		{Pointer: "/1", Identity: id(experimental), AccessChange: AccessRemoved, ViolationChange: ResolvedViolation},
	})
	e := r.After.Candidates[1].Evaluation
	if e.Resolution != policy.ExplicitDeny || !slices.Equal(e.DeniedBy, []string{"/Statement/1"}) || len(e.Statements) != 2 || !e.Statements[0].Match || !e.Statements[1].Match {
		t.Fatal("Deny correction evidence lost")
	}
	bothNegative := evaluate(t, "deny-experimental", "prod-main", []policy.Identity{id(prod)}, id(experimental))
	require(t, bothNegative, NoNewViolations, Counts{Compared: 1, UnchangedNotAdmitted: 1, NoViolation: 1}, []Change{{Pointer: "/0", Identity: id(experimental), AccessChange: UnchangedNotAdmitted, ViolationChange: NoViolation}})
	if bothNegative.Before.Candidates[0].Evaluation.Resolution != policy.ExplicitDeny || bothNegative.After.Candidates[0].Evaluation.Resolution != policy.NoAllowMatch {
		t.Fatal("distinct rejection resolutions were collapsed")
	}
	duplicate := fixture(t, "org-main-except-experimental")
	st := duplicate.Statements[1]
	st.Pointer = "/Statement/2"
	st.ProviderPointer = "/Statement/2/Principal/Federated"
	st.Clauses = slices.Clone(st.Clauses)
	for i := range st.Clauses {
		st.Clauses[i].Pointer = strings.Replace(st.Clauses[i].Pointer, "/Statement/1", "/Statement/2", 1)
		st.Clauses[i].Values = []policy.Value{{Text: st.Clauses[i].Values[0].Text, Pointer: st.Clauses[i].Pointer}}
	}
	duplicate.Statements = append(duplicate.Statements, st)
	denies, err := Evaluate(fixture(t, "org-wildcard-stringlike"), duplicate, check.Contract{RoleArn: role}, rows(id(experimental)), sources)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(denies.After.Candidates[0].Evaluation.DeniedBy, []string{"/Statement/1", "/Statement/2"}) {
		t.Fatal("not every matching Deny retained")
	}
}

func TestAlternativesAndNormalization(t *testing.T) {
	r := evaluate(t, "prod-main", "prod-main-release", []policy.Identity{id(prod)}, id(release))
	require(t, r, NewViolationsFound, Counts{Compared: 1, AccessAdded: 1, NewViolations: 1}, []Change{{Pointer: "/0", Identity: id(release), AccessChange: AccessAdded, ViolationChange: NewViolation}})
	want := []policy.AlternativeCheck{
		{Pointer: "/Statement/0/Condition/StringEquals/token.actions.githubusercontent.com:sub/0", Match: false},
		{Pointer: "/Statement/0/Condition/StringEquals/token.actions.githubusercontent.com:sub/1", Match: true},
	}
	if !reflect.DeepEqual(r.After.Candidates[0].Evaluation.Checks[2].Alternatives, want) {
		t.Fatal("later alternative evidence changed")
	}
	normalized := evaluate(t, "prod-main", "normalized-single", []policy.Identity{id(prod)}, id(prod))
	if normalized.Changes[0].AccessChange != UnchangedAdmitted || normalized.After.Candidates[0].Evaluation.Statement != "/Statement" ||
		normalized.After.Candidates[0].Evaluation.Checks[0].Pointer != "/Statement/Principal/Federated/0" {
		t.Fatal("normalization evidence lost")
	}
	later := evaluate(t, "prod-main", "prod-or-experimental", []policy.Identity{id(prod)}, id(experimental))
	if !slices.Equal(later.After.Candidates[0].Violation.AllowedBy, []string{"/Statement/1"}) || len(later.After.Candidates[0].Evaluation.Statements) != 2 || later.After.Candidates[0].Evaluation.Statements[0].Match {
		t.Fatal("later Allow evidence lost")
	}
	c := check.Contract{RoleArn: role, Approved: []policy.Identity{id(prod)}}
	candidates := rows(id(prod), id(release), id(experimental))
	b, a := fixture(t, "prod-main"), fixture(t, "prod-main-release")
	complete, err := Evaluate(b, a, c, candidates, sources)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(complete.Before, check.Evaluate(b, c, candidates)) || !reflect.DeepEqual(complete.After, check.Evaluate(a, c, candidates)) {
		t.Fatal("complete checker result changed")
	}
}

func TestFullTuples(t *testing.T) {
	otherAudience, otherProvider := id(prod), id(prod)
	otherAudience.Aud = "https://github.com/ghostid-lab"
	otherProvider.ProviderArn = "arn:aws:iam::999999999999:oidc-provider/token.actions.githubusercontent.com"
	r := evaluate(t, "prod-main", "org-wildcard-stringlike", []policy.Identity{id(prod)}, id(prod), otherAudience, otherProvider)
	require(t, r, NoNewViolations, Counts{Compared: 3, UnchangedAdmitted: 1, UnchangedNotAdmitted: 2, NoViolation: 3}, []Change{
		{Pointer: "/0", Identity: id(prod), Approved: true, AccessChange: UnchangedAdmitted, ViolationChange: NoViolation},
		{Pointer: "/1", Identity: otherAudience, AccessChange: UnchangedNotAdmitted, ViolationChange: NoViolation},
		{Pointer: "/2", Identity: otherProvider, AccessChange: UnchangedNotAdmitted, ViolationChange: NoViolation},
	})
}

func TestComparisonProperties(t *testing.T) {
	for _, pair := range [][2]string{{"prod-main", "org-wildcard-stringlike"}, {"org-wildcard-stringlike", "org-main-except-experimental"}, {"prod-main", "prod-main"}, {"org-wildcard-stringlike", "org-wildcard-stringlike"}} {
		forward := evaluate(t, pair[0], pair[1], []policy.Identity{id(prod)}, id(prod), id(experimental), id(release))
		reverse := evaluate(t, pair[1], pair[0], []policy.Identity{id(prod)}, id(prod), id(experimental), id(release))
		if forward.Counts.AccessAdded != reverse.Counts.AccessRemoved || forward.Counts.AccessRemoved != reverse.Counts.AccessAdded ||
			forward.Counts.NewViolations != reverse.Counts.ResolvedViolations || forward.Counts.ResolvedViolations != reverse.Counts.NewViolations ||
			forward.Counts.PersistentViolations != reverse.Counts.PersistentViolations || forward.Counts.UnchangedAdmitted != reverse.Counts.UnchangedAdmitted || forward.Counts.UnchangedNotAdmitted != reverse.Counts.UnchangedNotAdmitted {
			t.Fatal("comparison reversal property failed")
		}
		expanded := evaluate(t, pair[0], pair[1], []policy.Identity{id(prod), id(experimental)}, id(prod), id(experimental), id(release))
		if expanded.Counts.NewViolations > forward.Counts.NewViolations {
			t.Fatal("expanded fixed approval created a new violation")
		}
	}
	reordered := evaluate(t, "org-main-except-experimental", "org-main-except-experimental-reversed", []policy.Identity{id(prod)}, id(prod), id(experimental))
	if reordered.Counts != (Counts{Compared: 2, UnchangedAdmitted: 1, UnchangedNotAdmitted: 1, NoViolation: 2}) || !slices.Equal(reordered.After.Candidates[1].Evaluation.DeniedBy, []string{"/Statement/0"}) {
		t.Fatal("statement order created a regression or lost source locations")
	}
	a := evaluate(t, "prod-main", "org-wildcard-stringlike", []policy.Identity{id(prod)}, id(prod), id(experimental), id(release))
	b := evaluate(t, "prod-main", "org-wildcard-stringlike", []policy.Identity{id(prod)}, id(release), id(experimental), id(prod))
	if a.Counts != b.Counts || a.Status != b.Status || b.Changes[0].Identity != id(release) || b.Changes[2].Identity != id(prod) {
		t.Fatal("candidate permutation changed comparison")
	}
}

func TestDeterministicComparison(t *testing.T) {
	before := fixture(t, "prod-main")
	after := fixture(t, "prod-main-release")
	c := check.Contract{RoleArn: role, Approved: []policy.Identity{id(prod)}}
	candidates := rows(id(prod), id(release), id(release))
	var first []byte
	for i := 0; i < 50; i++ {
		r, err := Evaluate(before, after, c, candidates, sources)
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = data
		} else if !slices.Equal(first, data) {
			t.Fatal("comparison bytes vary")
		}
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "policies", "prod-main-release.json"))
	if err != nil {
		t.Fatal(err)
	}
	var reordered any
	if err := json.Unmarshal(raw, &reordered); err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(reordered)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := policy.ParsePolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Evaluate(before, parsed, c, candidates, sources)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(r)
	if !slices.Equal(first, data) {
		t.Fatal("object key ordering changed complete report")
	}
}

func TestComparisonInvariants(t *testing.T) {
	fresh := func() Result {
		return evaluate(t, "prod-main", "org-wildcard-stringlike", []policy.Identity{id(prod)}, id(prod), id(experimental))
	}
	for _, tc := range []struct {
		name   string
		change func(*Result)
	}{
		{"version", func(r *Result) { r.Version = 2 }},
		{"scope", func(r *Result) { r.Scope = "global" }},
		{"role", func(r *Result) { r.After.RoleArn = "different" }},
		{"missing side row", func(r *Result) { r.After.Candidates = r.After.Candidates[:1] }},
		{"pointer", func(r *Result) { r.After.Candidates[1].Pointer = "/0" }},
		{"identity", func(r *Result) { r.After.Candidates[1].Identity.Aud = "different" }},
		{"approval", func(r *Result) { r.After.Candidates[1].Approved = true }},
		{"change identity", func(r *Result) { r.Changes[1].Identity.Sub = "different" }},
		{"change approval", func(r *Result) { r.Changes[1].Approved = true }},
		{"status", func(r *Result) { r.Status = "unknown" }},
		{"counts", func(r *Result) { r.Counts.Compared = 1 }},
		{"nested counts", func(r *Result) { r.Before.Counts.NotAdmitted = 0 }},
		{"nested status", func(r *Result) { r.After.Status = check.NoViolations }},
		{"nested scope", func(r *Result) { r.Before.Scope = "unknown" }},
		{"decision", func(r *Result) { r.After.Candidates[1].Evaluation.Decision = "unknown" }},
		{"resolution", func(r *Result) { r.After.Candidates[1].Evaluation.Resolution = "unknown" }},
		{"candidate status", func(r *Result) { r.After.Candidates[1].Status = "unknown" }},
		{"missing violation", func(r *Result) { r.After.Candidates[1].Violation = nil }},
		{"extra violation", func(r *Result) { r.Before.Candidates[0].Violation = r.After.Candidates[1].Violation }},
		{"access enum", func(r *Result) { r.Changes[1].AccessChange = "unknown" }},
		{"violation enum", func(r *Result) { r.Changes[1].ViolationChange = "unknown" }},
		{"wrong supported change", func(r *Result) { r.Changes[1].ViolationChange = PersistentViolation }},
		{"unsupported evidence", func(r *Result) {
			r.After.Candidates[1].Evaluation.Unsupported = []policy.Issue{{Pointer: "/bad", Reason: "unknown"}}
		}},
		{"bad identity", func(r *Result) { r.Before.Candidates[0].Identity.Sub = "" }},
		{"bad evaluation scope", func(r *Result) { r.Before.Candidates[0].Evaluation.Scope = "unknown" }},
		{"bad violation role", func(r *Result) { r.After.Candidates[1].Violation.RoleArn = "different" }},
		{"bad contract reference", func(r *Result) { r.After.Candidates[1].Violation.ContractPointer = "/elsewhere" }},
		{"missing Allow list", func(r *Result) { r.After.Candidates[1].Violation.AllowedBy = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := fresh()
			tc.change(&r)
			if Validate(r) == nil {
				t.Fatal("inconsistent recorded result accepted")
			}
		})
	}
	p := fixture(t, "prod-main")
	c := check.Contract{RoleArn: role}
	if r, err := Evaluate(p, p, c, nil, sources); err == nil || !reflect.DeepEqual(r, Result{}) {
		t.Fatal("empty candidates accepted")
	}
	if r, err := Evaluate(p, p, check.Contract{RoleArn: "bad"}, rows(id(prod)), sources); err == nil || !reflect.DeepEqual(r, Result{}) {
		t.Fatal("invalid bound role accepted")
	}
	valid := fresh()
	candidates := rows(id(prod), id(experimental))
	for _, change := range []func(*check.Result){
		func(r *check.Result) { r.Candidates = r.Candidates[:1] },
		func(r *check.Result) {
			r.Candidates = slices.Clone(r.Candidates)
			r.Candidates[1].Identity.Sub = "different"
		},
		func(r *check.Result) { r.Candidates = slices.Clone(r.Candidates); r.Candidates[1].Pointer = "/wrong" },
	} {
		after := valid.After
		change(&after)
		if r, err := compare(valid.Before, after, candidates, sources); err == nil || !reflect.DeepEqual(r, Result{}) {
			t.Fatal("misaligned checker results produced a report")
		}
	}
	unknown := evaluate(t, "stringnotlike", "prod-main", nil, id(prod))
	unknown.Before.Candidates[0].Evaluation.Resolution = policy.NoAllowMatch
	if Validate(unknown) == nil {
		t.Fatal("unknown decision gained a definitive resolution")
	}
}
