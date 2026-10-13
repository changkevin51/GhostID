package diff

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"

	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/policy"
)

const audKey = "token.actions.githubusercontent.com:aud"
const subKey = "token.actions.githubusercontent.com:sub"

func parsedStatement(t *testing.T, conditions map[string]any) policy.Policy {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": []any{map[string]any{
		"Effect": "Allow", "Principal": map[string]any{"Federated": provider}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": conditions,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.ParsePolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCombinedClausesAndArrayPermutations(t *testing.T) {
	patterns := []string{"repo:ghostid-lab/production-deploy:ref:refs/heads/m*", "repo:ghostid-lab/production-deploy:ref:refs/heads/r*"}
	conditions := map[string]any{
		"StringEquals": map[string]any{audKey: audience, subKey: []string{prod, release, release}},
		"StringLike":   map[string]any{subKey: patterns},
	}
	after := parsedStatement(t, conditions)
	c := check.Contract{RoleArn: role, Approved: []policy.Identity{id(prod)}}
	candidates := rows(id(prod), id(release), id("repo:ghostid-lab/production-deploy:ref:refs/heads/feature"), id(experimental))
	r, err := Evaluate(fixture(t, "prod-main"), after, c, candidates, sources)
	if err != nil {
		t.Fatal(err)
	}
	require(t, r, NewViolationsFound, Counts{Compared: 4, AccessAdded: 1, UnchangedAdmitted: 1, UnchangedNotAdmitted: 2, NewViolations: 1, NoViolation: 3}, []Change{
		{Pointer: "/0", Identity: id(prod), Approved: true, AccessChange: UnchangedAdmitted, ViolationChange: NoViolation},
		{Pointer: "/1", Identity: id(release), AccessChange: AccessAdded, ViolationChange: NewViolation},
		{Pointer: "/2", Identity: candidates[2].Identity, AccessChange: UnchangedNotAdmitted, ViolationChange: NoViolation},
		{Pointer: "/3", Identity: id(experimental), AccessChange: UnchangedNotAdmitted, ViolationChange: NoViolation},
	})
	checks := r.After.Candidates[1].Evaluation.Checks
	if len(checks) != 4 || checks[2].Operator != "StringEquals" || checks[3].Operator != "StringLike" || !checks[2].Match || !checks[3].Match {
		t.Fatal("OR/AND clause evidence changed")
	}
	equal := []policy.AlternativeCheck{
		{Pointer: "/Statement/0/Condition/StringEquals/" + subKey + "/0", Match: false},
		{Pointer: "/Statement/0/Condition/StringEquals/" + subKey + "/1", Match: true},
		{Pointer: "/Statement/0/Condition/StringEquals/" + subKey + "/2", Match: true},
	}
	like := []policy.AlternativeCheck{
		{Pointer: "/Statement/0/Condition/StringLike/" + subKey + "/0", Match: false},
		{Pointer: "/Statement/0/Condition/StringLike/" + subKey + "/1", Match: true},
	}
	if !reflect.DeepEqual(checks[2].Alternatives, equal) || !reflect.DeepEqual(checks[3].Alternatives, like) {
		t.Fatal("failed, duplicate or later alternatives lost")
	}
	conditions["StringEquals"] = map[string]any{audKey: audience, subKey: []string{release, prod, release}}
	conditions["StringLike"] = map[string]any{subKey: []string{patterns[1], patterns[0]}}
	permuted := parsedStatement(t, conditions)
	permutation, err := Evaluate(after, permuted, c, candidates, sources)
	if err != nil {
		t.Fatal(err)
	}
	if permutation.Counts != (Counts{Compared: 4, UnchangedAdmitted: 2, UnchangedNotAdmitted: 2, PersistentViolations: 1, NoViolation: 3}) {
		t.Fatal("alternative permutation created a regression")
	}
	want := []policy.AlternativeCheck{
		{Pointer: "/Statement/0/Condition/StringEquals/" + subKey + "/0", Match: true},
		{Pointer: "/Statement/0/Condition/StringEquals/" + subKey + "/1", Match: false},
		{Pointer: "/Statement/0/Condition/StringEquals/" + subKey + "/2", Match: true},
	}
	if !reflect.DeepEqual(permutation.After.Candidates[1].Evaluation.Checks[2].Alternatives, want) {
		t.Fatal("permuted source evidence lost")
	}
	for _, failing := range []map[string]any{
		{"StringEquals": map[string]any{audKey: audience, subKey: []string{prod}}, "StringLike": map[string]any{subKey: patterns}},
		{"StringEquals": map[string]any{audKey: audience, subKey: []string{release}}, "StringLike": map[string]any{subKey: []string{patterns[0]}}},
	} {
		failed, err := Evaluate(after, parsedStatement(t, failing), c, rows(id(release)), sources)
		if err != nil {
			t.Fatal(err)
		}
		if failed.Changes[0].AccessChange != AccessRemoved || failed.Changes[0].ViolationChange != ResolvedViolation {
			t.Fatal("one passing clause bypassed the other operator")
		}
	}
}

func TestUnicodeAudienceAndLiteralOutcomes(t *testing.T) {
	identity := id(experimental)
	identity.Aud = "aud-é"
	exact := parsedStatement(t, map[string]any{"StringEquals": map[string]any{audKey: identity.Aud, subKey: experimental}})
	wildcardFree := parsedStatement(t, map[string]any{"StringLike": map[string]any{audKey: identity.Aud, subKey: experimental}})
	c := check.Contract{RoleArn: role}
	r, err := Evaluate(exact, wildcardFree, c, rows(identity), sources)
	if err != nil {
		t.Fatal(err)
	}
	if r.Counts != (Counts{Compared: 1, UnchangedAdmitted: 1, PersistentViolations: 1}) {
		t.Fatal("accepted Unicode equality changed")
	}
	wildcard := parsedStatement(t, map[string]any{"StringEquals": map[string]any{subKey: experimental}, "StringLike": map[string]any{audKey: "aud-*"}})
	r, err = Evaluate(exact, wildcard, c, rows(identity), sources)
	if err != nil {
		t.Fatal(err)
	}
	if r.Counts != (Counts{Compared: 1, Indeterminate: 1}) || r.Before.Candidates[0].Violation == nil || r.After.Candidates[0].Evaluation.Unsupported[0].Pointer != "/Statement/0/Condition/StringLike/"+audKey {
		t.Fatal("audience boundary lost definite before evidence")
	}
	literal := id("literal*?")
	eq := parsedStatement(t, map[string]any{"StringEquals": map[string]any{audKey: audience, subKey: []string{"literal*?"}}})
	r, err = Evaluate(eq, eq, c, rows(literal, id("literalXYZ")), sources)
	if err != nil {
		t.Fatal(err)
	}
	if r.Counts != (Counts{Compared: 2, UnchangedAdmitted: 1, UnchangedNotAdmitted: 1, PersistentViolations: 1, NoViolation: 1}) {
		t.Fatal("StringEquals wildcard text gained pattern semantics")
	}
}

func TestComparisonInputsRemainUnchanged(t *testing.T) {
	b, a := fixture(t, "prod-main"), fixture(t, "prod-main-release")
	c := check.Contract{RoleArn: role, Approved: []policy.Identity{id(prod)}}
	candidates := rows(id(prod), id(release), id(release))
	before, _ := json.Marshal([]any{b, a, c, candidates})
	if _, err := Evaluate(b, a, c, candidates, sources); err != nil {
		t.Fatal(err)
	}
	after, _ := json.Marshal([]any{b, a, c, candidates})
	if !slices.Equal(before, after) {
		t.Fatal("comparison changed fixed parsed inputs")
	}
}

func TestAdmittedFullTuples(t *testing.T) {
	otherAudience, otherProvider := id(prod), id(prod)
	otherAudience.Aud = "https://github.com/ghostid-lab"
	otherProvider.ProviderArn = "arn:aws:iam::999999999999:oidc-provider/token.actions.githubusercontent.com"
	statement := func(p string, aud any) map[string]any {
		return map[string]any{"Effect": "Allow", "Principal": map[string]any{"Federated": p},
			"Action": "sts:AssumeRoleWithWebIdentity", "Condition": map[string]any{
				"StringEquals": map[string]any{audKey: aud, subKey: prod},
			}}
	}
	raw, err := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": []any{
		statement(provider, []string{audience, otherAudience.Aud}), statement(otherProvider.ProviderArn, audience),
	}})
	if err != nil {
		t.Fatal(err)
	}
	after, err := policy.ParsePolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Evaluate(fixture(t, "prod-main"), after, check.Contract{RoleArn: role, Approved: []policy.Identity{id(prod)}},
		rows(id(prod), otherAudience, otherProvider), sources)
	if err != nil {
		t.Fatal(err)
	}
	require(t, r, NewViolationsFound, Counts{Compared: 3, AccessAdded: 2, UnchangedAdmitted: 1, NewViolations: 2, NoViolation: 1}, []Change{
		{Pointer: "/0", Identity: id(prod), Approved: true, AccessChange: UnchangedAdmitted, ViolationChange: NoViolation},
		{Pointer: "/1", Identity: otherAudience, AccessChange: AccessAdded, ViolationChange: NewViolation},
		{Pointer: "/2", Identity: otherProvider, AccessChange: AccessAdded, ViolationChange: NewViolation},
	})
	if !slices.Equal(r.After.Candidates[1].Violation.AllowedBy, []string{"/Statement/0"}) ||
		!slices.Equal(r.After.Candidates[2].Violation.AllowedBy, []string{"/Statement/1"}) {
		t.Fatal("equal subjects merged separate tuple proofs")
	}
	want := []policy.AlternativeCheck{
		{Pointer: "/Statement/0/Condition/StringEquals/" + audKey + "/0", Match: false},
		{Pointer: "/Statement/0/Condition/StringEquals/" + audKey + "/1", Match: true},
	}
	if !reflect.DeepEqual(r.After.Candidates[1].Evaluation.Statements[0].Checks[1].Alternatives, want) {
		t.Fatal("later audience alternative lost")
	}
}
