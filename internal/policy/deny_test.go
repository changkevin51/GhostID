package policy

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func denyStatement(provider, aud, sub string) string {
	return strings.Replace(statement(provider, aud, sub), effect, pair("Effect", "Deny"), 1)
}

func objectPolicy(st string) string {
	return `{"Version":"2012-10-17","Statement":` + st + `}`
}

// All arguments are handwritten expectations, independent of the reports.
func requireResolution(t *testing.T, r Result, decision Decision, resolution Resolution, effect string, denied []string) {
	t.Helper()
	if r.Decision != decision || r.Resolution != resolution || r.Effect != effect || !reflect.DeepEqual(r.DeniedBy, denied) {
		t.Fatalf("decision/resolution = %s/%s, effect = %q, denied_by = %q; want %s/%s, %q, %q", r.Decision, r.Resolution, r.Effect, r.DeniedBy, decision, resolution, effect, denied)
	}
	if r.Scope != "supplied_identity" || r.Reason == "" || r.Unsupported != nil {
		t.Fatalf("unsupported or incomplete supported result: %+v", r)
	}
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(data, &wire); err != nil {
		t.Fatal(err)
	}
	for field, want := range map[string]bool{
		"resolution": true, "effect": effect != "", "denied_by": len(denied) > 0,
		"statement": effect != "", "checks": effect != "", "statements": effect == "", "unsupported": false,
	} {
		if _, present := wire[field]; present != want {
			t.Errorf("field %s present = %v, want %v", field, present, want)
		}
	}
}

func requireAllowResolution(t *testing.T, r Result, expectedDecision Decision, flat bool) {
	t.Helper()
	resolution := NoAllowMatch
	if expectedDecision == MatchesTrust {
		resolution = AllowMatch
	}
	effect := "Allow"
	if !flat {
		effect = ""
	}
	requireResolution(t, r, expectedDecision, resolution, effect, nil)
}

func TestDenyResolution(t *testing.T) {
	a, n := statement(P, A, S), statement(P, A, EXP)
	d, dn := denyStatement(P, A, S), denyStatement(P, A, EXP)
	tests := []struct {
		name       string
		items      []string
		decision   Decision
		resolution Resolution
		effects    []string
		matches    []bool
		denied     []string
	}{
		{"allow matches", []string{a}, MatchesTrust, AllowMatch, []string{"Allow"}, []bool{true}, nil},
		{"allow misses", []string{n}, DoesNotMatchTrust, NoAllowMatch, []string{"Allow"}, []bool{false}, nil},
		{"deny matches", []string{d}, DoesNotMatchTrust, ExplicitDeny, []string{"Deny"}, []bool{true}, []string{B}},
		{"deny misses", []string{dn}, DoesNotMatchTrust, NoAllowMatch, []string{"Deny"}, []bool{false}, nil},
		{"allow then deny", []string{a, d}, DoesNotMatchTrust, ExplicitDeny, []string{"Allow", "Deny"}, []bool{true, true}, []string{"/Statement/1"}},
		{"deny then allow", []string{d, a}, DoesNotMatchTrust, ExplicitDeny, []string{"Deny", "Allow"}, []bool{true, true}, []string{"/Statement/0"}},
		{"allow with nonmatching deny", []string{a, dn}, MatchesTrust, AllowMatch, []string{"Allow", "Deny"}, []bool{true, false}, nil},
		{"nonmatching allow with deny", []string{n, d}, DoesNotMatchTrust, ExplicitDeny, []string{"Allow", "Deny"}, []bool{false, true}, []string{"/Statement/1"}},
		{"neither matches", []string{n, dn}, DoesNotMatchTrust, NoAllowMatch, []string{"Allow", "Deny"}, []bool{false, false}, nil},
		{"several allows cannot override", []string{a, a, d, a}, DoesNotMatchTrust, ExplicitDeny, []string{"Allow", "Allow", "Deny", "Allow"}, []bool{true, true, true, true}, []string{"/Statement/2"}},
		{"only later deny", []string{dn, n, d}, DoesNotMatchTrust, ExplicitDeny, []string{"Deny", "Allow", "Deny"}, []bool{false, false, true}, []string{"/Statement/2"}},
		{"several denies", []string{d, dn, a, d}, DoesNotMatchTrust, ExplicitDeny, []string{"Deny", "Deny", "Allow", "Deny"}, []bool{true, false, true, true}, []string{"/Statement/0", "/Statement/3"}},
		{"duplicate denies", []string{d, d}, DoesNotMatchTrust, ExplicitDeny, []string{"Deny", "Deny"}, []bool{true, true}, []string{"/Statement/0", "/Statement/1"}},
	}
	pointers := []string{"/Statement/0", "/Statement/1", "/Statement/2", "/Statement/3"}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := evaluate(t, statements(tt.items...), ident(P, A, S))
			flatEffect := ""
			if len(tt.items) == 1 {
				flatEffect = tt.effects[0]
			}
			requireResolution(t, r, tt.decision, tt.resolution, flatEffect, tt.denied)
			if len(tt.items) == 1 {
				if r.Statement != B || !reflect.DeepEqual(r.Checks, wantChecks(B, true, true, tt.matches[0])) {
					t.Errorf("flat evidence = %+v", r)
				}
				return
			}
			var want []StatementResult
			for i := range tt.items {
				want = append(want, StatementResult{Statement: pointers[i], Effect: tt.effects[i], Match: tt.matches[i], Checks: wantChecks(pointers[i], true, true, tt.matches[i])})
			}
			if !reflect.DeepEqual(r.Statements, want) {
				t.Errorf("groups = %+v, want %+v", r.Statements, want)
			}
		})
	}
}

func TestDenyNumericSourceOrder(t *testing.T) {
	items := make([]string, 12)
	for i := range items {
		items[i] = denyStatement(P, A, EXP)
	}
	items[2], items[10] = denyStatement(P, A, S), denyStatement(P, A, S)
	pointers := []string{"/Statement/0", "/Statement/1", "/Statement/2", "/Statement/3", "/Statement/4", "/Statement/5", "/Statement/6", "/Statement/7", "/Statement/8", "/Statement/9", "/Statement/10", "/Statement/11"}
	matches := []bool{false, false, true, false, false, false, false, false, false, false, true, false}
	r := evaluate(t, statements(items...), ident(P, A, S))
	requireResolution(t, r, DoesNotMatchTrust, ExplicitDeny, "", []string{"/Statement/2", "/Statement/10"})
	if len(r.Statements) != 12 {
		t.Fatalf("groups = %+v", r.Statements)
	}
	for i, group := range r.Statements {
		want := StatementResult{Statement: pointers[i], Effect: "Deny", Match: matches[i], Checks: wantChecks(pointers[i], true, true, matches[i])}
		if !reflect.DeepEqual(group, want) {
			t.Errorf("group %d = %+v, want %+v", i, group, want)
		}
	}
	values := []string{EXP, EXP, S, EXP, EXP, EXP, EXP, EXP, EXP, EXP, S, EXP}
	r = evaluate(t, doc(pair("Effect", "Deny"), principal, action, obj("Condition", obj("StringEquals", pair(KA, A), raw(KS, list(values...))))), ident(P, A, S))
	requireResolution(t, r, DoesNotMatchTrust, ExplicitDeny, "Deny", []string{B})
	at := SE + "/" + KS
	want := []AlternativeCheck{{at + "/0", false}, {at + "/1", false}, {at + "/2", true}, {at + "/3", false}, {at + "/4", false}, {at + "/5", false}, {at + "/6", false}, {at + "/7", false}, {at + "/8", false}, {at + "/9", false}, {at + "/10", true}, {at + "/11", false}}
	if !reflect.DeepEqual(r.Checks[2].Alternatives, want) {
		t.Errorf("alternatives = %+v, want %+v", r.Checks[2].Alternatives, want)
	}
}

func TestDenyMatching(t *testing.T) {
	se, sl := SE+"/"+KS, SL+"/"+KS
	seSub := func(v string) string { return obj("Condition", obj("StringEquals", pair(KA, A), raw(KS, v))) }
	slSub := func(v string) string {
		return obj("Condition", obj("StringEquals", pair(KA, A)), obj("StringLike", raw(KS, v)))
	}
	both := func(exact, pattern string) string {
		return obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, exact)), obj("StringLike", pair(KS, pattern)))
	}
	aud := wantClause("aud", "StringEquals", SE+"/"+KA, true)
	tests := []struct {
		name, condition, identity string
		match                     bool
		checks                    []Check
	}{
		{"equals", cond, ident(P, A, S), true, wantChecks(B, true, true, true)},
		{"provider mismatch", cond, ident(P2, A, S), false, wantChecks(B, false, true, true)},
		{"audience mismatch", cond, ident(P, A2, S), false, wantChecks(B, true, false, true)},
		{"subject mismatch", cond, ident(P, A, EXP), false, wantChecks(B, true, true, false)},
		{"split operators", slSub(`"` + ORG + `"`), ident(P, A, S), true, []Check{{Field: "providerArn", Pointer: B + "/Principal/Federated", Match: true}, aud, wantClause("sub", "StringLike", sl, true)}},
		{"wildcard misses", slSub(`"` + ORG + `"`), ident(P, A, R), false, []Check{{Field: "providerArn", Pointer: B + "/Principal/Federated", Match: true}, aud, wantClause("sub", "StringLike", sl, false)}},
		{"later alternative", seSub(list(EXP, S)), ident(P, A, S), true, []Check{{Field: "providerArn", Pointer: B + "/Principal/Federated", Match: true}, aud, wantClause("sub", "StringEquals", se, true, AlternativeCheck{se + "/0", false}, AlternativeCheck{se + "/1", true})}},
		{"duplicate alternatives", seSub(list(S, S)), ident(P, A, S), true, []Check{{Field: "providerArn", Pointer: B + "/Principal/Federated", Match: true}, aud, wantClause("sub", "StringEquals", se, true, AlternativeCheck{se + "/0", true}, AlternativeCheck{se + "/1", true})}},
		{"several wildcard matches", slSub(list("repo:*", ORG)), ident(P, A, S), true, []Check{{Field: "providerArn", Pointer: B + "/Principal/Federated", Match: true}, aud, wantClause("sub", "StringLike", sl, true, AlternativeCheck{sl + "/0", true}, AlternativeCheck{sl + "/1", true})}},
		{"later wildcard match", slSub(list("other:*", ORG)), ident(P, A, S), true, []Check{{Field: "providerArn", Pointer: B + "/Principal/Federated", Match: true}, aud, wantClause("sub", "StringLike", sl, true, AlternativeCheck{sl + "/0", false}, AlternativeCheck{sl + "/1", true})}},
		{"literal wildcard misses", seSub(list("repo:*", R)), ident(P, A, S), false, []Check{{Field: "providerArn", Pointer: B + "/Principal/Federated", Match: true}, aud, wantClause("sub", "StringEquals", se, false, AlternativeCheck{se + "/0", false}, AlternativeCheck{se + "/1", false})}},
		{"literal wildcard matches", seSub(list("repo:*", R)), ident(P, A, "repo:*"), true, []Check{{Field: "providerArn", Pointer: B + "/Principal/Federated", Match: true}, aud, wantClause("sub", "StringEquals", se, true, AlternativeCheck{se + "/0", true}, AlternativeCheck{se + "/1", false})}},
		{"both operators pass", both(S, ORG), ident(P, A, S), true, append(wantChecks(B, true, true, true), wantClause("sub", "StringLike", sl, true))},
		{"equals fails like passes", both(EXP, ORG), ident(P, A, S), false, append(wantChecks(B, true, true, false), wantClause("sub", "StringLike", sl, true))},
		{"equals passes like fails", both(S, "other:*"), ident(P, A, S), false, append(wantChecks(B, true, true, true), wantClause("sub", "StringLike", sl, false))},
		{"Unicode equals", seSub(list(S, U)), ident(P, A, U), true, []Check{{Field: "providerArn", Pointer: B + "/Principal/Federated", Match: true}, aud, wantClause("sub", "StringEquals", se, true, AlternativeCheck{se + "/0", false}, AlternativeCheck{se + "/1", true})}},
		{"Unicode like literal", slSub(list(S, U)), ident(P, A, U), true, []Check{{Field: "providerArn", Pointer: B + "/Principal/Federated", Match: true}, aud, wantClause("sub", "StringLike", sl, true, AlternativeCheck{sl + "/0", false}, AlternativeCheck{sl + "/1", true})}},
		{"Unicode audience equals", obj("Condition", obj("StringEquals", pair(KA, "stś.amazonaws.com"), pair(KS, S))), ident(P, "stś.amazonaws.com", S), true, wantChecks(B, true, true, true)},
		{"Unicode audience like literal", obj("Condition", obj("StringLike", pair(KA, "stś.amazonaws.com")), obj("StringEquals", pair(KS, S))), ident(P, "stś.amazonaws.com", S), true, []Check{{Field: "providerArn", Pointer: B + "/Principal/Federated", Match: true}, wantClause("aud", "StringLike", SL+"/"+KA, true), wantClause("sub", "StringEquals", se, true)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st := "{" + join(pair("Effect", "Deny"), principal, action, tt.condition) + "}"
			for _, mixed := range []bool{false, true} {
				policy := statements(st)
				decision, resolution, denied := DoesNotMatchTrust, NoAllowMatch, []string(nil)
				if mixed {
					id, err := ParseIdentity([]byte(tt.identity))
					if err != nil {
						t.Fatal(err)
					}
					policy = statements(st, statement(id.ProviderArn, id.Aud, id.Sub))
					decision, resolution = MatchesTrust, AllowMatch
				}
				if tt.match {
					decision, resolution, denied = DoesNotMatchTrust, ExplicitDeny, []string{B}
				}
				r := evaluate(t, policy, tt.identity)
				effect := "Deny"
				checks := r.Checks
				if mixed {
					effect = ""
					if len(r.Statements) != 2 || r.Statements[0].Effect != "Deny" || r.Statements[0].Match != tt.match || r.Statements[1].Effect != "Allow" || !r.Statements[1].Match {
						t.Fatalf("groups = %+v", r.Statements)
					}
					checks = r.Statements[0].Checks
				}
				requireResolution(t, r, decision, resolution, effect, denied)
				if !reflect.DeepEqual(checks, tt.checks) {
					t.Errorf("checks = %+v, want %+v", checks, tt.checks)
				}
			}
		})
	}
}

func TestDenyCompleteness(t *testing.T) {
	d, a := denyStatement(P, A, S), statement(P, A, S)
	docD := func(condition string) string {
		return "{" + join(pair("Effect", "Deny"), principal, action, condition) + "}"
	}
	unknown := obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, S)), stringNotLike)
	type completenessCase struct {
		name, policy, identity, statement string
		pointers                          []string
	}
	tests := []completenessCase{
		{"allow plus unsupported deny", statements(a, docD(unknown)), ident(P, A, S), "", []string{"/Statement/1/Condition/StringNotLike"}},
		{"deny plus unknown elsewhere", statements(d, strings.Replace(docD(unknown), pair("Effect", "Deny"), effect, 1)), ident(P, A, S), "", []string{"/Statement/1/Condition/StringNotLike"}},
		{"unknown deny with failed check", statements(docD(unknown)), ident(P2, A, EXP), B, []string{C + "/StringNotLike"}},
		{"missing audience", statements(docD(obj("Condition", obj("StringEquals", pair(KS, S))))), ident(P, A, S), B, []string{C}},
		{"missing subject", statements(docD(obj("Condition", obj("StringEquals", pair(KA, A))))), ident(P, A, S), B, []string{C}},
		{"no condition", doc(pair("Effect", "Deny"), principal, action), ident(P, A, S), B, []string{C}},
		{"wildcard principal", doc(pair("Effect", "Deny"), pair("Principal", "*"), action, cond), ident(P, A, S), B, []string{B + "/Principal"}},
		{"not principal replacement", doc(pair("Effect", "Deny"), obj("NotPrincipal", pair("Federated", P)), action, cond), ident(P, A, S), B, []string{B + "/NotPrincipal", B + "/Principal"}},
		{"not action replacement", doc(pair("Effect", "Deny"), principal, pair("NotAction", "sts:*"), cond), ident(P, A, S), B, []string{B + "/Action", B + "/NotAction"}},
		{"split claims cannot deny", statements(docD(obj("Condition", obj("StringEquals", pair(KA, A)))), docD(obj("Condition", obj("StringEquals", pair(KS, S))))), ident(P, A, S), "", []string{"/Statement/0/Condition", "/Statement/1/Condition"}},
		{"tied missing claims", statements(docD(obj("Condition")), docD(obj("Condition"))), ident(P, A, S), "", []string{"/Statement/0/Condition", "/Statement/0/Condition", "/Statement/1/Condition", "/Statement/1/Condition"}},
		{"variable after match", statements(d, docD(obj("Condition", obj("StringEquals", pair(KA, A), raw(KS, list(S, "${repo}")))))), ident(P, A, S), "", []string{"/Statement/1/Condition/StringEquals/" + KS + "/1"}},
		{"variable within matching deny", statements(docD(obj("Condition", obj("StringEquals", pair(KA, A), raw(KS, list(S, "${repo}")))))), ident(P, A, S), B, []string{SE + "/" + KS + "/1"}},
		{"number and boolean deny alternatives", statements(d, docD(obj("Condition", obj("StringEquals", pair(KA, A), raw(KS, `["`+S+`",123,true]`))))), ident(P, A, S), "", []string{"/Statement/1/Condition/StringEquals/" + KS + "/1", "/Statement/1/Condition/StringEquals/" + KS + "/2"}},
		{"Unicode deny wildcard pattern", statements(d, docD(obj("Condition", obj("StringEquals", pair(KA, A)), obj("StringLike", raw(KS, list(S, "dé*")))))), ident(P, A, S), "", []string{"/Statement/1/Condition/StringLike/" + KS + "/1"}},
	}
	for _, field := range []string{KA, KS} {
		aud, sub, supplied := A, U, U
		if field == KA {
			aud, sub, supplied = "stś.amazonaws.com", S, "stś.amazonaws.com"
		}
		exact := denyStatement(P, aud, sub)
		wild := "{" + join(effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, aud), pair(KS, sub)), obj("StringLike", raw(field, list(supplied, "*", "?*"))))) + "}"
		at := "/Statement/1/Condition/StringLike/" + field
		tests = append(tests,
			completenessCase{"deny plus Unicode " + field, statements(exact, wild), ident(P, aud, sub), "", []string{at + "/1", at + "/2"}},
			completenessCase{"policy before Unicode " + field, statements(exact, wild, docD(unknown)), ident(P, aud, sub), "", []string{"/Statement/2/Condition/StringNotLike"}},
		)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			requireUnsupported(t, evaluate(t, tt.policy, tt.identity), tt.statement, tt.pointers)
		})
	}
}

func TestDenyClaimArraysAndIsolation(t *testing.T) {
	arrayDeny := "{" + join(pair("Effect", "Deny"), principal, action, obj("Condition", obj("StringEquals", raw(KA, list(A2, A)), raw(KS, list(EXP, S))))) + "}"
	as, ss := SE+"/"+KA, SE+"/"+KS
	for _, tt := range []struct {
		name, aud, sub         string
		audMatches, subMatches []bool
		match                  bool
	}{
		{"both later alternatives", A, S, []bool{false, true}, []bool{false, true}, true},
		{"audience fails", "other", S, []bool{false, false}, []bool{false, true}, false},
		{"subject fails", A, F, []bool{false, true}, []bool{false, false}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			want := []Check{{Field: "providerArn", Pointer: B + "/Principal/Federated", Match: true},
				wantClause("aud", "StringEquals", as, tt.audMatches[1], AlternativeCheck{as + "/0", tt.audMatches[0]}, AlternativeCheck{as + "/1", tt.audMatches[1]}),
				wantClause("sub", "StringEquals", ss, tt.subMatches[1], AlternativeCheck{ss + "/0", tt.subMatches[0]}, AlternativeCheck{ss + "/1", tt.subMatches[1]})}
			r := evaluate(t, statements(arrayDeny), ident(P, tt.aud, tt.sub))
			resolution, denied := NoAllowMatch, []string(nil)
			if tt.match {
				resolution, denied = ExplicitDeny, []string{B}
			}
			requireResolution(t, r, DoesNotMatchTrust, resolution, "Deny", denied)
			if !reflect.DeepEqual(r.Checks, want) {
				t.Errorf("checks = %+v, want %+v", r.Checks, want)
			}
		})
	}
	for _, tt := range []struct {
		name   string
		items  []string
		checks [][]Check
	}{
		{"provider cannot mix", []string{denyStatement(P, A, S), denyStatement(P2, A, EXP)}, [][]Check{wantChecks("/Statement/0", true, true, false), wantChecks("/Statement/1", false, true, true)}},
		{"audience cannot mix", []string{denyStatement(P, A, S), denyStatement(P, A2, EXP)}, [][]Check{wantChecks("/Statement/0", true, true, false), wantChecks("/Statement/1", true, false, true)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := evaluate(t, statements(tt.items...), ident(P, A, EXP))
			requireResolution(t, r, DoesNotMatchTrust, NoAllowMatch, "", nil)
			want := []StatementResult{{Statement: "/Statement/0", Effect: "Deny", Match: false, Checks: tt.checks[0]}, {Statement: "/Statement/1", Effect: "Deny", Match: false, Checks: tt.checks[1]}}
			if !reflect.DeepEqual(r.Statements, want) {
				t.Errorf("groups = %+v, want %+v", r.Statements, want)
			}
		})
	}
	for _, values := range [][]string{{S, R}, {R, S}, {R, S, S}} {
		st := "{" + join(pair("Effect", "Deny"), principal, action, obj("Condition", obj("StringEquals", pair(KA, A), raw(KS, list(values...))))) + "}"
		requireResolution(t, evaluate(t, statements(st), ident(P, A, S)), DoesNotMatchTrust, ExplicitDeny, "Deny", []string{B})
		requireResolution(t, evaluate(t, statements(st), ident(P, A, F)), DoesNotMatchTrust, NoAllowMatch, "Deny", nil)
	}
}

func TestEffectClassification(t *testing.T) {
	for _, effect := range []string{"Allow", "Deny"} {
		p, err := ParsePolicy([]byte(doc(pair("Effect", effect), principal, action, cond)))
		if err != nil || len(p.Statements) != 1 || p.Statements[0].Effect != effect || p.Unsupported != nil {
			t.Fatalf("parsed Effect %q = %+v, error %v", effect, p, err)
		}
	}
	for _, value := range []string{"allow", "deny", "DENY", "Allow ", " Deny", ""} {
		t.Run("unsupported "+value, func(t *testing.T) {
			requireUnsupported(t, evaluate(t, doc(pair("Effect", value), principal, action, cond), ident(P, A, S)), B, []string{B + "/Effect"})
		})
	}
	requireUnsupported(t, evaluate(t, doc(principal, action, cond), ident(P, A, S)), B, []string{B + "/Effect"})
	for _, value := range []string{"123", "true", "null", "{}", "[]", `["Deny"]`} {
		t.Run("type "+value, func(t *testing.T) {
			_, err := ParsePolicy([]byte(doc(raw("Effect", value), principal, action, cond)))
			if err == nil || !strings.Contains(err.Error(), B+"/Effect:") {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestDenyInputErrors(t *testing.T) {
	for _, op := range []string{"StringEquals", "StringLike"} {
		for _, bad := range []string{"null", "{}", "[]"} {
			t.Run(op+bad, func(t *testing.T) {
				condition := obj("Condition", obj("StringEquals", pair(KA, A)), obj(op, raw(KS, `["`+S+`",`+bad+`]`)))
				if op == "StringEquals" {
					condition = obj("Condition", obj(op, pair(KA, A), raw(KS, `["`+S+`",`+bad+`]`)))
				}
				st := "{" + join(pair("Effect", "Deny"), principal, action, condition) + "}"
				_, err := ParsePolicy([]byte(statements(denyStatement(P, A, S), st)))
				at := "/Statement/1/Condition/" + op + "/" + KS + "/1:"
				if err == nil || !strings.Contains(err.Error(), at) {
					t.Fatalf("error = %v, want %s", err, at)
				}
			})
		}
	}
	for _, first := range []string{statement(P, A, S), denyStatement(P, A, S)} {
		_, err := ParsePolicy([]byte(statements(first, "null")))
		if err == nil || !strings.Contains(err.Error(), "/Statement/1:") {
			t.Fatalf("error = %v", err)
		}
	}
}

func TestDenyNormalizationAndProperties(t *testing.T) {
	d, dn, a := denyStatement(P, A, S), denyStatement(P, A, EXP), statement(P, A, S)
	for _, st := range []string{d, a} {
		for _, duplicate := range []bool{false, true} {
			items := []string{st, dn}
			if duplicate {
				items = append(items, st)
			}
			for _, reverse := range []bool{false, true} {
				ordered := slices.Clone(items)
				if reverse {
					slices.Reverse(ordered)
				}
				r := evaluate(t, statements(ordered...), ident(P, A, S))
				if st == a {
					requireResolution(t, r, MatchesTrust, AllowMatch, "", nil)
				} else {
					denied := []string{"/Statement/0"}
					if reverse {
						denied = []string{"/Statement/1"}
					}
					if duplicate {
						denied = []string{"/Statement/0", "/Statement/2"}
					}
					requireResolution(t, r, DoesNotMatchTrust, ExplicitDeny, "", denied)
				}
			}
		}
	}
	for _, items := range [][]string{{dn}, {dn, dn}, {dn, denyStatement(P, A, R)}} {
		effect := ""
		if len(items) == 1 {
			effect = "Deny"
		}
		requireResolution(t, evaluate(t, statements(items...), ident(P, A, S)), DoesNotMatchTrust, NoAllowMatch, effect, nil)
	}
	for _, items := range [][]string{{d, a}, {a, d, a}, {a, a, d}} {
		denied := []string{"/Statement/0"}
		if len(items) == 3 {
			denied = []string{"/Statement/1"}
			if items[2] == d {
				denied = []string{"/Statement/2"}
			}
		}
		requireResolution(t, evaluate(t, statements(items...), ident(P, A, S)), DoesNotMatchTrust, ExplicitDeny, "", denied)
	}
	for mask := 0; mask < 32; mask++ {
		fed, act, aud, sub := `"`+P+`"`, `"sts:AssumeRoleWithWebIdentity"`, `"`+A+`"`, `"`+S+`"`
		if mask&1 != 0 {
			fed = list(P)
		}
		if mask&2 != 0 {
			act = list("sts:AssumeRoleWithWebIdentity")
		}
		if mask&4 != 0 {
			aud = list(A)
		}
		if mask&8 != 0 {
			sub = list(S)
		}
		st := "{" + join(pair("Effect", "Deny"), obj("Principal", raw("Federated", fed)), raw("Action", act), obj("Condition", obj("StringEquals", raw(KA, aud), raw(KS, sub)))) + "}"
		policy, base := statements(st), B
		if mask&16 != 0 {
			policy, base = objectPolicy(st), "/Statement"
		}
		r := evaluate(t, policy, ident(P, A, S))
		requireResolution(t, r, DoesNotMatchTrust, ExplicitDeny, "Deny", []string{base})
		want := wantChecks(base, true, true, true)
		if mask&1 != 0 {
			want[0].Pointer += "/0"
		}
		if mask&4 != 0 {
			want[1].Alternatives = []AlternativeCheck{{want[1].Pointer + "/0", true}}
		}
		if mask&8 != 0 {
			want[2].Alternatives = []AlternativeCheck{{want[2].Pointer + "/0", true}}
		}
		if r.Statement != base || !reflect.DeepEqual(r.Checks, want) {
			t.Errorf("mask %d evidence = %+v, want %+v", mask, r, want)
		}
	}
}

func TestDenyKeyOrderAndDeterminism(t *testing.T) {
	original := statements(statement(P, A, S), denyStatement(P, A, S), denyStatement(P, A, EXP), denyStatement(P, A, S))
	reorderedDeny := "{" + join(cond, action, principal, pair("Effect", "Deny")) + "}"
	reordered := `{"Statement":[` + strings.Join([]string{statement(P, A, S), reorderedDeny, denyStatement(P, A, EXP), reorderedDeny}, ",") + `],"Version":"2012-10-17"}`
	r := evaluate(t, original, ident(P, A, S))
	requireResolution(t, r, DoesNotMatchTrust, ExplicitDeny, "", []string{"/Statement/1", "/Statement/3"})
	if other := evaluate(t, reordered, ident(P, A, S)); !reflect.DeepEqual(r, other) {
		t.Errorf("object order changed result: %+v vs %+v", r, other)
	}
	arrayDeny := "{" + join(pair("Effect", "Deny"), principal, action, obj("Condition", obj("StringEquals", raw(KA, list(A2, A)), raw(KS, list(R, S, S))))) + "}"
	for _, policy := range []string{original, statements(statement(P, A, S), arrayDeny), objectPolicy(denyStatement(P, A, S)), statements(denyStatement(P, A, S), "{"+join(pair("Effect", "Deny"), principal, action, obj("Condition"))+"}")} {
		first, err := json.Marshal(evaluate(t, policy, ident(P, A, S)))
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 50; i++ {
			data, err := json.Marshal(evaluate(t, policy, ident(P, A, S)))
			if err != nil {
				t.Fatal(err)
			}
			if string(data) != string(first) {
				t.Fatalf("output changed at run %d", i)
			}
		}
	}
}
