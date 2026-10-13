package report

import (
	"strings"
	"testing"

	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/policy"
)

func TestDenyAlternativesAndCombinedOperators(t *testing.T) {
	allow := statement("/Statement/0", "Allow", "repo:ghostid-lab/*", "StringLike")
	deny := statement("/Statement/1", "Deny", experimental, "StringEquals")
	for i, values := range [][]string{{"other-audience", audience}, {prod, experimental, experimental}} {
		cl := &deny.Clauses[i]
		cl.Array = true
		cl.Values = nil
		for j, text := range values {
			// Small explicit source indices for these independently specified lists.
			indices := []string{"/0", "/1", "/2"}
			cl.Values = append(cl.Values, policy.Value{Text: text, Pointer: cl.Pointer + indices[j]})
		}
	}
	likeAt := "/Statement/1/Condition/StringLike/" + subKey
	deny.Clauses = append(deny.Clauses, policy.Clause{Field: "sub", Operator: "StringLike", Pointer: likeAt, Values: []policy.Value{{Text: "repo:ghostid-lab/*", Pointer: likeAt}}})
	p := policy.Policy{Statements: []policy.Statement{allow, deny}}
	id := policy.Identity{ProviderArn: provider, Aud: audience, Sub: experimental}
	r := check.Evaluate(p, check.Contract{RoleArn: role}, []check.Candidate{{Pointer: "/0", Identity: id}})
	text := render(t, p, r)
	contains(t, text, "resolution=explicit_deny", `denied_by: policy "/Statement/1"`, `aud/0" value="other-audience" match=false`, `aud/1" value="sts.amazonaws.com" match=true`, `sub/0" value="repo:ghostid-lab/production-deploy:ref:refs/heads/main" match=false`, `sub/1" value="repo:ghostid-lab/experimental:ref:refs/heads/main" match=true`, `sub/2" value="repo:ghostid-lab/experimental:ref:refs/heads/main" match=true`, `sub StringLike: policy "/Statement/1/Condition/StringLike/token.actions.githubusercontent.com:sub" value="repo:ghostid-lab/*" match=true`)
	if strings.Count(text, "alternatives (OR)") != 2 {
		t.Fatal("Deny alternatives incomplete")
	}
	// Either failed clause makes this Deny inapplicable; the Allow remains applicable.
	for _, field := range []string{"aud", "sub equals", "sub like", "provider"} {
		changed := deny
		changed.Clauses = append([]policy.Clause(nil), deny.Clauses...)
		switch field {
		case "aud":
			changed.Clauses[0].Values = []policy.Value{{Text: "other", Pointer: deny.Clauses[0].Pointer + "/0"}}
		case "sub equals":
			changed.Clauses[1].Values = []policy.Value{{Text: prod, Pointer: deny.Clauses[1].Pointer + "/0"}}
		case "sub like":
			changed.Clauses[2].Values = []policy.Value{{Text: "other*", Pointer: likeAt}}
		case "provider":
			changed.Provider = "other-provider"
		}
		p.Statements = []policy.Statement{allow, changed}
		r = check.Evaluate(p, check.Contract{RoleArn: role}, []check.Candidate{{Pointer: "/0", Identity: id}})
		text = render(t, p, r)
		contains(t, text, "status=violation approved=false decision=matches_trust resolution=allow_match", `allowed_by: policy "/Statement/0"`)
		absent(t, text, "denied_by:", `policy "/Statement/1": effect=Deny`)
	}
}

func TestLiteralWildcardAndUnicodeEvidence(t *testing.T) {
	for _, tc := range []struct{ op, sub string }{{"StringEquals", "literal*?"}, {"StringEquals", "opaque:é/subject"}, {"StringLike", "opaque:é/subject"}} {
		st := statement("/Statement", "Deny", tc.sub, tc.op)
		id := policy.Identity{ProviderArn: provider, Aud: audience, Sub: tc.sub}
		p := policy.Policy{Statements: []policy.Statement{st}}
		r := check.Evaluate(p, check.Contract{RoleArn: role}, []check.Candidate{{Pointer: "/0", Identity: id}})
		text := render(t, p, r)
		contains(t, text, "resolution=explicit_deny", `policy "/Statement": effect=Deny match=true`)
		if tc.op == "StringEquals" && tc.sub == "literal*?" {
			contains(t, text, `value="literal*?" match=true`)
		} else {
			contains(t, text, `value="opaque:\u00e9/subject" match=true`)
		}
	}
}
