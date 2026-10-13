package policy

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const (
	R  = "repo:ghostid-lab/production-deploy:ref:refs/heads/release"
	F  = "repo:ghostid-lab/production-deploy:ref:refs/heads/feature-x"
	A2 = "https://github.com/ghostid-lab"
	P2 = "arn:aws:iam::210987654321:oidc-provider/token.actions.githubusercontent.com"
	U  = "repo:ghostid-lab/production-deploy:ref:refs/heads/déploiement"
)

func list(values ...string) string {
	data, err := json.Marshal(values)
	if err != nil {
		panic(err)
	}
	return string(data)
}

func statement(provider, aud, sub string) string {
	return "{" + join(effect, obj("Principal", pair("Federated", provider)), action,
		obj("Condition", obj("StringEquals", pair(KA, aud), pair(KS, sub)))) + "}"
}

func statements(items ...string) string {
	return `{"Version":"2012-10-17","Statement":[` + strings.Join(items, ",") + `]}`
}

// Expected check metadata comes from the documented schema and handwritten
// booleans; these helpers never inspect parsed policies or evaluation results.
func wantClause(field, op, at string, match bool, alternatives ...AlternativeCheck) Check {
	return Check{Field: field, Operator: op, Pointer: at, Match: match, Alternatives: alternatives}
}

func wantChecks(base string, provider, aud, sub bool) []Check {
	return []Check{
		{Field: "providerArn", Pointer: base + "/Principal/Federated", Match: provider},
		wantClause("aud", "StringEquals", base+"/Condition/StringEquals/"+KA, aud),
		wantClause("sub", "StringEquals", base+"/Condition/StringEquals/"+KS, sub),
	}
}

func TestValueAlternatives(t *testing.T) {
	ae := wantClause("aud", "StringEquals", SE+"/"+KA, true)
	se := wantClause("sub", "StringEquals", SE+"/"+KS, true)
	as, ss, ls, la := SE+"/"+KA, SE+"/"+KS, SL+"/"+KS, SL+"/"+KA
	seSub := func(value string) string { return obj("Condition", obj("StringEquals", pair(KA, A), raw(KS, value))) }
	slSub := func(value string) string {
		return obj("Condition", obj("StringEquals", pair(KA, A)), obj("StringLike", raw(KS, value)))
	}
	both := func(likeValues string) string {
		return obj("Condition", obj("StringEquals", pair(KA, A), raw(KS, list(S, R))), obj("StringLike", raw(KS, likeValues)))
	}
	tests := []struct {
		name, condition, identity string
		want                      Decision
		checks                    []Check
	}{
		{"scalar", seSub(`"` + S + `"`), ident(P, A, S), MatchesTrust, []Check{ae, se}},
		{"singleton", seSub(list(S)), ident(P, A, S), MatchesTrust, []Check{ae, wantClause("sub", "StringEquals", ss, true, AlternativeCheck{ss + "/0", true})}},
		{"first", seSub(list(S, R)), ident(P, A, S), MatchesTrust, []Check{ae, wantClause("sub", "StringEquals", ss, true, AlternativeCheck{ss + "/0", true}, AlternativeCheck{ss + "/1", false})}},
		{"later", seSub(list(S, R)), ident(P, A, R), MatchesTrust, []Check{ae, wantClause("sub", "StringEquals", ss, true, AlternativeCheck{ss + "/0", false}, AlternativeCheck{ss + "/1", true})}},
		{"no alternative", seSub(list(S, R)), ident(P, A, F), DoesNotMatchTrust, []Check{ae, wantClause("sub", "StringEquals", ss, false, AlternativeCheck{ss + "/0", false}, AlternativeCheck{ss + "/1", false})}},
		{"experimental rejected", seSub(list(S, R)), ident(P, A, EXP), DoesNotMatchTrust, []Check{ae, wantClause("sub", "StringEquals", ss, false, AlternativeCheck{ss + "/0", false}, AlternativeCheck{ss + "/1", false})}},
		{"duplicates", seSub(list(S, S)), ident(P, A, S), MatchesTrust, []Check{ae, wantClause("sub", "StringEquals", ss, true, AlternativeCheck{ss + "/0", true}, AlternativeCheck{ss + "/1", true})}},
		{"equals wildcard literal", seSub(list("repo:ghostid-lab/*", R)), ident(P, A, S), DoesNotMatchTrust, []Check{ae, wantClause("sub", "StringEquals", ss, false, AlternativeCheck{ss + "/0", false}, AlternativeCheck{ss + "/1", false})}},
		{"equals literal wildcard matches", seSub(list("repo:ghostid-lab/*", R)), ident(P, A, "repo:ghostid-lab/*"), MatchesTrust, []Check{ae, wantClause("sub", "StringEquals", ss, true, AlternativeCheck{ss + "/0", true}, AlternativeCheck{ss + "/1", false})}},
		{"like singleton", slSub(list(ORG)), ident(P, A, S), MatchesTrust, []Check{ae, wantClause("sub", "StringLike", ls, true, AlternativeCheck{ls + "/0", true})}},
		{"like later", slSub(list("repo:other-org/*", ORG)), ident(P, A, S), MatchesTrust, []Check{ae, wantClause("sub", "StringLike", ls, true, AlternativeCheck{ls + "/0", false}, AlternativeCheck{ls + "/1", true})}},
		{"like both match", slSub(list("repo:ghostid-lab/*", ORG)), ident(P, A, S), MatchesTrust, []Check{ae, wantClause("sub", "StringLike", ls, true, AlternativeCheck{ls + "/0", true}, AlternativeCheck{ls + "/1", true})}},
		{"audience later", obj("Condition", obj("StringEquals", raw(KA, list(A2, A)), pair(KS, S))), ident(P, A, S), MatchesTrust, []Check{wantClause("aud", "StringEquals", as, true, AlternativeCheck{as + "/0", false}, AlternativeCheck{as + "/1", true}), se}},
		{"both claims later", obj("Condition", obj("StringEquals", raw(KA, list(A2, A)), raw(KS, list(S, R)))), ident(P, A, R), MatchesTrust, []Check{wantClause("aud", "StringEquals", as, true, AlternativeCheck{as + "/0", false}, AlternativeCheck{as + "/1", true}), wantClause("sub", "StringEquals", ss, true, AlternativeCheck{ss + "/0", false}, AlternativeCheck{ss + "/1", true})}},
		{"aud fails sub passes", obj("Condition", obj("StringEquals", raw(KA, list(A2, A)), raw(KS, list(S, R)))), ident(P, "other", R), DoesNotMatchTrust, []Check{wantClause("aud", "StringEquals", as, false, AlternativeCheck{as + "/0", false}, AlternativeCheck{as + "/1", false}), wantClause("sub", "StringEquals", ss, true, AlternativeCheck{ss + "/0", false}, AlternativeCheck{ss + "/1", true})}},
		{"aud passes sub fails", obj("Condition", obj("StringEquals", raw(KA, list(A2, A)), raw(KS, list(S, R)))), ident(P, A, F), DoesNotMatchTrust, []Check{wantClause("aud", "StringEquals", as, true, AlternativeCheck{as + "/0", false}, AlternativeCheck{as + "/1", true}), wantClause("sub", "StringEquals", ss, false, AlternativeCheck{ss + "/0", false}, AlternativeCheck{ss + "/1", false})}},
		{"both operators pass", both(list("repo:other-org/*", "repo:ghostid-lab/*")), ident(P, A, R), MatchesTrust, []Check{ae, wantClause("sub", "StringEquals", ss, true, AlternativeCheck{ss + "/0", false}, AlternativeCheck{ss + "/1", true}), wantClause("sub", "StringLike", ls, true, AlternativeCheck{ls + "/0", false}, AlternativeCheck{ls + "/1", true})}},
		{"equals passes like fails", both(list(ORG, "repo:other-org/*")), ident(P, A, R), DoesNotMatchTrust, []Check{ae, wantClause("sub", "StringEquals", ss, true, AlternativeCheck{ss + "/0", false}, AlternativeCheck{ss + "/1", true}), wantClause("sub", "StringLike", ls, false, AlternativeCheck{ls + "/0", false}, AlternativeCheck{ls + "/1", false})}},
		{"equals fails like passes", both(list("repo:other-org/*", "repo:ghostid-lab/*")), ident(P, A, F), DoesNotMatchTrust, []Check{ae, wantClause("sub", "StringEquals", ss, false, AlternativeCheck{ss + "/0", false}, AlternativeCheck{ss + "/1", false}), wantClause("sub", "StringLike", ls, true, AlternativeCheck{ls + "/0", false}, AlternativeCheck{ls + "/1", true})}},
		{"empty string alternative", seSub(list("")), ident(P, A, S), DoesNotMatchTrust, []Check{ae, wantClause("sub", "StringEquals", ss, false, AlternativeCheck{ss + "/0", false})}},
		{"empty then matching string", seSub(list("", S)), ident(P, A, S), MatchesTrust, []Check{ae, wantClause("sub", "StringEquals", ss, true, AlternativeCheck{ss + "/0", false}, AlternativeCheck{ss + "/1", true})}},
		{"Unicode equals later", seSub(list(S, U)), ident(P, A, U), MatchesTrust, []Check{ae, wantClause("sub", "StringEquals", ss, true, AlternativeCheck{ss + "/0", false}, AlternativeCheck{ss + "/1", true})}},
		{"Unicode like literal later", slSub(list(S, U)), ident(P, A, U), MatchesTrust, []Check{ae, wantClause("sub", "StringLike", ls, true, AlternativeCheck{ls + "/0", false}, AlternativeCheck{ls + "/1", true})}},
		{"Unicode wildcard literal in equals", seSub(list("dé*", S)), ident(P, A, "dé*"), MatchesTrust, []Check{ae, wantClause("sub", "StringEquals", ss, true, AlternativeCheck{ss + "/0", true}, AlternativeCheck{ss + "/1", false})}},
		{"Unicode audience literal", obj("Condition", obj("StringLike", raw(KA, list(A, "stś.amazonaws.com"))), obj("StringEquals", pair(KS, S))), ident(P, "stś.amazonaws.com", S), MatchesTrust, []Check{wantClause("aud", "StringLike", la, true, AlternativeCheck{la + "/0", false}, AlternativeCheck{la + "/1", true}), se}},
		{"like audience alternatives", obj("Condition", obj("StringLike", raw(KA, list("api:*", "sts.*"))), obj("StringEquals", pair(KS, S))), ident(P, A, S), MatchesTrust, []Check{wantClause("aud", "StringLike", la, true, AlternativeCheck{la + "/0", false}, AlternativeCheck{la + "/1", true}), se}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := evaluate(t, doc(effect, principal, action, tt.condition), tt.identity)
			requireAllowResolution(t, r, tt.want, true)
			want := append([]Check{{Field: "providerArn", Pointer: B + "/Principal/Federated", Match: true}}, tt.checks...)
			if r.Decision != tt.want || r.Scope != "supplied_identity" || r.Statement != B || r.Statements != nil || r.Unsupported != nil {
				t.Fatalf("result = %+v, want supported %s with flat evidence", r, tt.want)
			}
			if !reflect.DeepEqual(r.Checks, want) {
				t.Errorf("checks = %+v, want %+v", r.Checks, want)
			}
		})
	}
}

func TestStatementAlternatives(t *testing.T) {
	s0, s1 := "/Statement/0", "/Statement/1"
	prod, exp := statement(P, A, S), statement(P, A, EXP)
	tests := []struct {
		name, policy, identity string
		want                   Decision
		groups                 []StatementResult
	}{
		{"first", statements(prod, exp), ident(P, A, S), MatchesTrust, []StatementResult{{Statement: s0, Effect: "Allow", Match: true, Checks: wantChecks(s0, true, true, true)}, {Statement: s1, Effect: "Allow", Match: false, Checks: wantChecks(s1, true, true, false)}}},
		{"later", statements(prod, exp), ident(P, A, EXP), MatchesTrust, []StatementResult{{Statement: s0, Effect: "Allow", Match: false, Checks: wantChecks(s0, true, true, false)}, {Statement: s1, Effect: "Allow", Match: true, Checks: wantChecks(s1, true, true, true)}}},
		{"both", statements(prod, prod), ident(P, A, S), MatchesTrust, []StatementResult{{Statement: s0, Effect: "Allow", Match: true, Checks: wantChecks(s0, true, true, true)}, {Statement: s1, Effect: "Allow", Match: true, Checks: wantChecks(s1, true, true, true)}}},
		{"none", statements(prod, exp), ident(P, A, F), DoesNotMatchTrust, []StatementResult{{Statement: s0, Effect: "Allow", Match: false, Checks: wantChecks(s0, true, true, false)}, {Statement: s1, Effect: "Allow", Match: false, Checks: wantChecks(s1, true, true, false)}}},
		{"provider and sub not mixed", statements(prod, statement(P2, A, EXP)), ident(P, A, EXP), DoesNotMatchTrust, []StatementResult{{Statement: s0, Effect: "Allow", Match: false, Checks: wantChecks(s0, true, true, false)}, {Statement: s1, Effect: "Allow", Match: false, Checks: wantChecks(s1, false, true, true)}}},
		{"later provider matches", statements(prod, statement(P2, A, EXP)), ident(P2, A, EXP), MatchesTrust, []StatementResult{{Statement: s0, Effect: "Allow", Match: false, Checks: wantChecks(s0, false, true, false)}, {Statement: s1, Effect: "Allow", Match: true, Checks: wantChecks(s1, true, true, true)}}},
		{"aud and sub not mixed", statements(prod, statement(P, A2, EXP)), ident(P, A, EXP), DoesNotMatchTrust, []StatementResult{{Statement: s0, Effect: "Allow", Match: false, Checks: wantChecks(s0, true, true, false)}, {Statement: s1, Effect: "Allow", Match: false, Checks: wantChecks(s1, true, false, true)}}},
		{"N22 split operators", statements("{"+join(effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A)), stringLike))+"}", "{"+join(effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A)), stringLike))+"}"), ident(P, A, S), MatchesTrust, []StatementResult{
			{Statement: s0, Effect: "Allow", Match: true, Checks: []Check{{Field: "providerArn", Pointer: s0 + "/Principal/Federated", Match: true}, wantClause("aud", "StringEquals", s0+"/Condition/StringEquals/"+KA, true), wantClause("sub", "StringLike", s0+"/Condition/StringLike/"+KS, true)}},
			{Statement: s1, Effect: "Allow", Match: true, Checks: []Check{{Field: "providerArn", Pointer: s1 + "/Principal/Federated", Match: true}, wantClause("aud", "StringEquals", s1+"/Condition/StringEquals/"+KA, true), wantClause("sub", "StringLike", s1+"/Condition/StringLike/"+KS, true)}},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := evaluate(t, tt.policy, tt.identity)
			requireAllowResolution(t, r, tt.want, false)
			if r.Decision != tt.want || r.Scope != "supplied_identity" || r.Statement != "" || r.Checks != nil || r.Unsupported != nil {
				t.Fatalf("result = %+v, want grouped %s", r, tt.want)
			}
			if !reflect.DeepEqual(r.Statements, tt.groups) {
				t.Errorf("groups = %+v, want %+v", r.Statements, tt.groups)
			}
		})
	}
}

func TestNormalization(t *testing.T) {
	objectDoc := func(body string) string { return `{"Version":"2012-10-17","Statement":{` + body + `}}` }
	normalized := objectDoc(join(effect, obj("Principal", raw("Federated", list(P))), raw("Action", list("sts:AssumeRoleWithWebIdentity")), obj("Condition", obj("StringEquals", raw(KA, list(A)), raw(KS, list(S))))))
	tests := []struct {
		name, policy, base string
		checks             []Check
	}{
		{"statement array", trust(P, A, S), B, wantChecks(B, true, true, true)},
		{"statement object", objectDoc(canonical), "/Statement", wantChecks("/Statement", true, true, true)},
		{"action singleton", doc(effect, principal, raw("Action", list("sts:AssumeRoleWithWebIdentity")), cond), B, wantChecks(B, true, true, true)},
		{"provider singleton", doc(effect, obj("Principal", raw("Federated", list(P))), action, cond), B, []Check{{Field: "providerArn", Pointer: B + "/Principal/Federated/0", Match: true}, wantClause("aud", "StringEquals", SE+"/"+KA, true), wantClause("sub", "StringEquals", SE+"/"+KS, true)}},
		{"combined", normalized, "/Statement", []Check{
			{Field: "providerArn", Pointer: "/Statement/Principal/Federated/0", Match: true},
			wantClause("aud", "StringEquals", "/Statement/Condition/StringEquals/"+KA, true, AlternativeCheck{"/Statement/Condition/StringEquals/" + KA + "/0", true}),
			wantClause("sub", "StringEquals", "/Statement/Condition/StringEquals/"+KS, true, AlternativeCheck{"/Statement/Condition/StringEquals/" + KS + "/0", true}),
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := evaluate(t, tt.policy, ident(P, A, S))
			requireAllowResolution(t, r, MatchesTrust, true)
			if r.Decision != MatchesTrust || r.Statement != tt.base || r.Statements != nil || r.Unsupported != nil || !reflect.DeepEqual(r.Checks, tt.checks) {
				t.Errorf("result = %+v, want flat checks %+v", r, tt.checks)
			}
		})
	}
}

func TestNumericStatementOrder(t *testing.T) {
	items := make([]string, 12)
	for i := range items {
		items[i] = statement(P, A, EXP)
	}
	items[2], items[10] = statement(P, A, S), statement(P, A, S)
	wantPointers := []string{"/Statement/0", "/Statement/1", "/Statement/2", "/Statement/3", "/Statement/4", "/Statement/5", "/Statement/6", "/Statement/7", "/Statement/8", "/Statement/9", "/Statement/10", "/Statement/11"}
	wantMatches := []bool{false, false, true, false, false, false, false, false, false, false, true, false}
	r := evaluate(t, statements(items...), ident(P, A, S))
	requireAllowResolution(t, r, MatchesTrust, false)
	if r.Decision != MatchesTrust || r.Statement != "" || r.Checks != nil || len(r.Statements) != 12 {
		t.Fatalf("result = %+v", r)
	}
	for i, group := range r.Statements {
		if group.Effect != "Allow" || group.Statement != wantPointers[i] || group.Match != wantMatches[i] || !reflect.DeepEqual(group.Checks, wantChecks(wantPointers[i], true, true, wantMatches[i])) {
			t.Errorf("group %d = %+v", i, group)
		}
	}
}

func TestNumericAlternativeOrder(t *testing.T) {
	values := make([]string, 12)
	for i := range values {
		values[i] = EXP
	}
	values[2], values[10] = S, S
	at := SE + "/" + KS
	want := []AlternativeCheck{
		{at + "/0", false}, {at + "/1", false}, {at + "/2", true}, {at + "/3", false},
		{at + "/4", false}, {at + "/5", false}, {at + "/6", false}, {at + "/7", false},
		{at + "/8", false}, {at + "/9", false}, {at + "/10", true}, {at + "/11", false},
	}
	r := evaluate(t, doc(effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), raw(KS, list(values...))))), ident(P, A, S))
	if r.Decision != MatchesTrust || len(r.Checks) != 3 {
		t.Fatalf("result = %+v", r)
	}
	requireAllowResolution(t, r, MatchesTrust, true)
	if !reflect.DeepEqual(r.Checks[2].Alternatives, want) {
		t.Errorf("alternatives = %+v, want %+v", r.Checks[2].Alternatives, want)
	}
}

func requireUnsupported(t *testing.T, r Result, statement string, pointers []string) {
	t.Helper()
	if r.Decision != Indeterminate {
		t.Fatalf("decision/resolution = %s/%s, want indeterminate with no resolution", r.Decision, r.Resolution)
	}
	if r.Decision != Indeterminate || r.Scope != "supplied_identity" || r.Statement != statement || r.Checks != nil || r.Statements != nil || r.Resolution != "" || r.Effect != "" || r.DeniedBy != nil {
		t.Fatalf("result = %+v, want indeterminate without match evidence", r)
	}
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(data, &wire); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"checks", "statements", "resolution", "effect", "denied_by"} {
		if _, present := wire[field]; present {
			t.Errorf("indeterminate contains %s", field)
		}
	}
	var got []string
	for _, issue := range r.Unsupported {
		got = append(got, issue.Pointer)
		if issue.Reason == "" {
			t.Error("empty issue reason")
		}
	}
	if !slices.Equal(got, pointers) {
		t.Errorf("pointers = %q, want %q", got, pointers)
	}
	for i := 1; i < len(r.Unsupported); i++ {
		a, b := r.Unsupported[i-1], r.Unsupported[i]
		if a.Pointer > b.Pointer || (a.Pointer == b.Pointer && a.Reason > b.Reason) {
			t.Errorf("issues not sorted: %+v", r.Unsupported)
		}
	}
}

func TestCompositionIndeterminate(t *testing.T) {
	prod := statement(P, A, S)
	unsupported := "{" + join(effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, S)), stringNotLike)) + "}"
	incomplete := "{" + join(effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A)))) + "}"
	unicodeLike := "{" + join(effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A)), obj("StringLike", raw(KS, list(U, "repo:*"))))) + "}"
	seSub := func(value string) string {
		return doc(effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), raw(KS, value))))
	}
	slSub := func(value string) string {
		return doc(effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A)), obj("StringLike", raw(KS, value))))
	}
	tests := []struct {
		name, policy, identity, statement string
		pointers                          []string
	}{
		{"empty array", seSub("[]"), ident(P, A, S), B, []string{SE + "/" + KS}},
		{"variable later", seSub(list(S, "${aws:PrincipalTag/repo}")), ident(P, A, S), B, []string{SE + "/" + KS + "/1"}},
		{"number and boolean later", seSub(`["` + S + `",123,true]`), ident(P, A, S), B, []string{SE + "/" + KS + "/1", SE + "/" + KS + "/2"}},
		{"unsupported item counts for coverage", seSub("[123]"), ident(P, A, S), B, []string{SE + "/" + KS + "/0"}},
		{"pattern Unicode later", slSub(list(S, "dé*")), ident(P, A, S), B, []string{SL + "/" + KS + "/1"}},
		{"variable before Unicode", slSub(list(S, "dé${*}")), ident(P, A, S), B, []string{SL + "/" + KS + "/1"}},
		{"context Unicode despite literal match", slSub(list(U, "repo:*")), ident(P, A, U), B, []string{SL + "/" + KS + "/1"}},
		{"context Unicode wrong provider", slSub(list(U, "repo:*")), ident(P2, A, U), B, []string{SL + "/" + KS + "/1"}},
		{"every wildcard checked", slSub(list("*", "*", U, "?*")), ident(P, A, U), B, []string{SL + "/" + KS + "/0", SL + "/" + KS + "/1", SL + "/" + KS + "/3"}},
		{"audience pattern Unicode", doc(effect, principal, action, obj("Condition", obj("StringEquals", pair(KS, S)), obj("StringLike", raw(KA, list(A, "stś.*"))))), ident(P, A, S), B, []string{SL + "/" + KA + "/1"}},
		{"audience context Unicode", doc(effect, principal, action, obj("Condition", obj("StringEquals", pair(KS, S)), obj("StringLike", raw(KA, list("stś.amazonaws.com", "sts.*"))))), ident(P, "stś.amazonaws.com", S), B, []string{SL + "/" + KA + "/1"}},
		{"unsupported later", statements(prod, unsupported), ident(P, A, S), "", []string{"/Statement/1/Condition/StringNotLike"}},
		{"unsupported first", statements(unsupported, prod), ident(P, A, S), "", []string{"/Statement/0/Condition/StringNotLike"}},
		{"coverage isolated later", statements(prod, incomplete), ident(P, A, S), "", []string{"/Statement/1/Condition"}},
		{"coverage isolated first", statements(incomplete, prod), ident(P, A, S), "", []string{"/Statement/0/Condition"}},
		{"claims cannot cover another statement", statements(incomplete, "{"+join(effect, principal, action, obj("Condition", obj("StringEquals", pair(KS, S))))+"}"), ident(P, A, S), "", []string{"/Statement/0/Condition", "/Statement/1/Condition"}},
		{"Unicode later statement", statements(statement(P, A, U), unicodeLike), ident(P, A, U), "", []string{"/Statement/1/Condition/StringLike/" + KS + "/1"}},
		{"Unicode first statement", statements(unicodeLike, statement(P, A, U)), ident(P, A, U), "", []string{"/Statement/0/Condition/StringLike/" + KS + "/1"}},
		{"policy issue precedes context", statements(unicodeLike, unsupported), ident(P, A, U), "", []string{"/Statement/1/Condition/StringNotLike"}},
		{"tied issues across statements", statements("{"+join(effect, principal, action, obj("Condition"))+"}", "{"+join(effect, principal, action, obj("Condition"))+"}"), ident(P, A, S), "", []string{"/Statement/0/Condition", "/Statement/0/Condition", "/Statement/1/Condition", "/Statement/1/Condition"}},
		{"empty statements", statements(), ident(P, A, S), "", []string{"/Statement"}},
		{"missing statements", `{"Version":"2012-10-17"}`, ident(P, A, S), "", []string{"/Statement"}},
	}
	for _, field := range []string{"Action", "Federated"} {
		for _, value := range []string{"[]", `["x","y"]`, `[null,{}]`} {
			body, at := join(effect, principal, raw("Action", value), cond), B+"/Action"
			if field == "Federated" {
				body, at = join(effect, obj("Principal", raw("Federated", value)), action, cond), B+"/Principal/Federated"
			}
			tests = append(tests, struct {
				name, policy, identity, statement string
				pointers                          []string
			}{field + " opaque " + value, doc(body), ident(P, A, S), B, []string{at}})
		}
	}
	tests = append(tests,
		struct {
			name, policy, identity, statement string
			pointers                          []string
		}{"unsupported singleton action", doc(effect, principal, raw("Action", list("sts:*")), cond), ident(P, A, S), B, []string{B + "/Action/0"}},
		struct {
			name, policy, identity, statement string
			pointers                          []string
		}{"unsupported singleton provider", doc(effect, obj("Principal", raw("Federated", list("arn:aws:iam::123456789012:oidc-provider/gitlab.com"))), action, cond), ident(P, A, S), B, []string{B + "/Principal/Federated/0"}},
	)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			requireUnsupported(t, evaluate(t, tt.policy, tt.identity), tt.statement, tt.pointers)
		})
	}
}

func TestBlock3InputErrors(t *testing.T) {
	tests := []struct{ name, policy, pointer string }{
		{"unsupported value then malformed value", doc(effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), raw(KS, `["`+S+`",123,null]`)))), SE + "/" + KS + "/2"},
		{"later non-object statement", statements(statement(P, A, S), "null"), "/Statement/1"},
		{"later malformed statement", statements(statement(P, A, S), "{"+join(raw("Effect", "null"), principal, action, cond)+"}"), "/Statement/1/Effect"},
		{"unsupported then malformed statement", statements("{"+join(pair("Effect", "deny"), principal, action, cond)+"}", "null"), "/Statement/1"},
		{"object statement inspected", `{"Version":"2012-10-17","Statement":{` + join(effect, principal, raw("Action", "null"), cond) + `}}`, "/Statement/Action"},
	}
	for _, op := range []string{"StringEquals", "StringLike"} {
		for _, bad := range []string{"null", `{"value":"x"}`, `["x"]`, "[]"} {
			condition := obj("Condition", obj("StringEquals", pair(KA, A)), obj(op, raw(KS, `["`+S+`",`+bad+`]`)))
			if op == "StringEquals" {
				condition = obj("Condition", obj(op, pair(KA, A), raw(KS, `["`+S+`",`+bad+`]`)))
			}
			tests = append(tests, struct{ name, policy, pointer string }{op + " later " + bad, doc(effect, principal, action, condition), C + "/" + op + "/" + KS + "/1"})
		}
	}
	for _, field := range []string{"Action", "Federated"} {
		for _, bad := range []string{"null", "123", "true", `{"value":"x"}`, `["x"]`} {
			body, at := join(effect, principal, raw("Action", "["+bad+"]"), cond), B+"/Action/0"
			if field == "Federated" {
				body, at = join(effect, obj("Principal", raw("Federated", "["+bad+"]")), action, cond), B+"/Principal/Federated/0"
			}
			tests = append(tests, struct{ name, policy, pointer string }{field + " invalid singleton " + bad, doc(body), at})
		}
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParsePolicy([]byte(tt.policy))
			if err == nil || !strings.HasPrefix(err.Error(), tt.pointer+":") {
				t.Errorf("error = %v, want error at %s", err, tt.pointer)
			}
		})
	}
}

func TestArrayClassifications(t *testing.T) {
	for _, op := range []string{"StringEquals", "StringLike"} {
		for _, key := range []string{KA, KS} {
			first := A
			if key == KS {
				first = S
			}
			base := C + "/" + op + "/" + key
			for _, tt := range []struct {
				name, value string
				issues      []string
				errorAt     string
			}{
				{"empty", "[]", []string{base}, ""},
				{"variable", list(first, "${*}"), []string{base + "/1"}, ""},
				{"number boolean", `["` + first + `",123,false]`, []string{base + "/1", base + "/2"}, ""},
				{"null", `["` + first + `",null]`, nil, base + "/1"},
				{"object", `["` + first + `",{}]`, nil, base + "/1"},
				{"nested", `["` + first + `",[]]`, nil, base + "/1"},
			} {
				t.Run(op+"/"+key+"/"+tt.name, func(t *testing.T) {
					aud, sub := pair(KA, A), pair(KS, S)
					if key == KA {
						aud = raw(KA, tt.value)
					} else {
						sub = raw(KS, tt.value)
					}
					input := doc(effect, principal, action, obj("Condition", obj(op, aud, sub)))
					p, err := ParsePolicy([]byte(input))
					if tt.errorAt != "" {
						if err == nil || !strings.HasPrefix(err.Error(), tt.errorAt+":") {
							t.Errorf("error = %v, want item error at %s", err, tt.errorAt)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					requireUnsupported(t, Evaluate(p, Identity{ProviderArn: P, Aud: A, Sub: S}), B, tt.issues)
				})
			}
		}
	}
	for _, tt := range []struct {
		name, policy string
		issues       []string
		errorAt      string
	}{
		{"unknown operator arrays opaque", doc(effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, S)), obj("StringNotLike", raw(KS, "[null,[]]")))), []string{C + "/StringNotLike"}, ""},
		{"unknown key arrays opaque", doc(effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, S), raw("unknown", "[null,[]]")))), []string{SE + "/unknown"}, ""},
		{"deny malformed alternative", doc(pair("Effect", "Deny"), principal, action, obj("Condition", obj("StringEquals", pair(KA, A), raw(KS, `["`+S+`",null]`)))), nil, SE + "/" + KS + "/1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p, err := ParsePolicy([]byte(tt.policy))
			if tt.errorAt != "" {
				if err == nil || !strings.HasPrefix(err.Error(), tt.errorAt+":") {
					t.Errorf("error = %v, want %s", err, tt.errorAt)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			requireUnsupported(t, Evaluate(p, Identity{ProviderArn: P, Aud: A, Sub: S}), B, tt.issues)
		})
	}
}

func TestCompositionKeyOrder(t *testing.T) {
	se := obj("StringEquals", raw(KA, list(A2, A)), raw(KS, list(S, R)))
	sl := obj("StringLike", raw(KA, list("api:*", "sts.*")), raw(KS, list("repo:other-org/*", "repo:ghostid-lab/*")))
	ordered := "{" + join(effect, principal, action, obj("Condition", se, sl)) + "}"
	reordered := "{" + join(obj("Condition", obj("StringLike", raw(KS, list("repo:other-org/*", "repo:ghostid-lab/*")), raw(KA, list("api:*", "sts.*"))), obj("StringEquals", raw(KS, list(S, R)), raw(KA, list(A2, A)))), action, principal, effect) + "}"
	for _, tt := range []struct{ name, first, second string }{
		{"flat arrays", statements(ordered), `{"Statement":[` + reordered + `],"Version":"2012-10-17"}`},
		{"grouped arrays", statements(statement(P, A, F), ordered), `{"Statement":[` + statement(P, A, F) + `,` + reordered + `],"Version":"2012-10-17"}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := evaluate(t, tt.first, ident(P, A, R))
			b := evaluate(t, tt.second, `{"sub":"`+R+`","aud":"`+A+`","providerArn":"`+P+`"}`)
			if a.Decision != MatchesTrust || b.Decision != MatchesTrust || !reflect.DeepEqual(a, b) {
				t.Errorf("key order changed results:\n%+v\n%+v", a, b)
			}
		})
	}
}

func TestCompositionProperties(t *testing.T) {
	for _, tt := range []struct {
		name     string
		policy   []string
		identity string
		want     Decision
	}{
		{"alternatives match", []string{doc(effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), raw(KS, list(S, R))))), doc(effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), raw(KS, list(R, S))))), doc(effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), raw(KS, list(S, R, R)))))}, ident(P, A, R), MatchesTrust},
		{"alternatives nonmatch", []string{doc(effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), raw(KS, list(S, R))))), doc(effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), raw(KS, list(R, S, S)))))}, ident(P, A, F), DoesNotMatchTrust},
		{"statement permutations match", []string{statements(statement(P, A, S), statement(P, A, EXP)), statements(statement(P, A, EXP), statement(P, A, S))}, ident(P, A, EXP), MatchesTrust},
		{"statement permutations nonmatch", []string{statements(statement(P, A, S), statement(P, A, EXP)), statements(statement(P, A, EXP), statement(P, A, S))}, ident(P, A, F), DoesNotMatchTrust},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, input := range tt.policy {
				if r := evaluate(t, input, tt.identity); r.Decision != tt.want {
					t.Errorf("decision = %s, want %s", r.Decision, tt.want)
				}
			}
		})
	}
	for _, op := range []string{"StringEquals", "StringLike"} {
		for mask := 0; mask < 32; mask++ {
			p, a, aud, sub := principal, action, pair(KA, A), pair(KS, S)
			if mask&1 != 0 {
				p = obj("Principal", raw("Federated", list(P)))
			}
			if mask&2 != 0 {
				a = raw("Action", list("sts:AssumeRoleWithWebIdentity"))
			}
			if mask&4 != 0 {
				aud = raw(KA, list(A))
			}
			if mask&8 != 0 {
				sub = raw(KS, list(S))
			}
			body := join(effect, p, a, obj("Condition", obj(op, aud, sub)))
			input := doc(body)
			if mask&16 != 0 {
				input = `{"Version":"2012-10-17","Statement":{` + body + `}}`
			}
			for _, tt := range []struct {
				identity string
				want     Decision
			}{{ident(P, A, S), MatchesTrust}, {ident(P, A, F), DoesNotMatchTrust}, {ident(P2, A, S), DoesNotMatchTrust}} {
				if r := evaluate(t, input, tt.identity); r.Decision != tt.want {
					t.Errorf("%s normalization mask %d: decision = %s, want %s", op, mask, r.Decision, tt.want)
				}
			}
		}
	}
}

func TestCompositionDeterminism(t *testing.T) {
	inputs := []string{
		doc(effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), raw(KS, list(S, R))))),
		statements(statement(P, A, S), statement(P, A, EXP)),
		statements("{"+join(effect, principal, action, obj("Condition"))+"}", "{"+join(effect, principal, action, obj("Condition"))+"}"),
	}
	for _, input := range inputs {
		var first []byte
		for i := 0; i < 50; i++ {
			out, err := json.Marshal(evaluate(t, input, ident(P, A, S)))
			if err != nil {
				t.Fatal(err)
			}
			if i == 0 {
				first = out
			} else if string(out) != string(first) {
				t.Fatalf("run %d changed output:\n%s\n%s", i, first, out)
			}
		}
	}
}
