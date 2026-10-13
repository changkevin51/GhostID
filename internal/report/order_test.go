package report

import (
	"strings"
	"testing"

	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/policy"
)

func TestAlternativeNumericOrderAndPermutations(t *testing.T) {
	indices := []string{"/0", "/1", "/2", "/3", "/4", "/5", "/6", "/7", "/8", "/9", "/10", "/11"}
	for _, effect := range []string{"Allow", "Deny"} {
		st := statement("/Statement", effect, experimental, "StringEquals")
		cl := &st.Clauses[1]
		cl.Array, cl.Values = true, nil
		for i, index := range indices {
			text := prod
			if i == 2 || i == 10 {
				text = experimental
			}
			cl.Values = append(cl.Values, policy.Value{Text: text, Pointer: cl.Pointer + index})
		}
		p := policy.Policy{Statements: []policy.Statement{st}}
		id := policy.Identity{ProviderArn: provider, Aud: audience, Sub: experimental}
		r := check.Evaluate(p, check.Contract{RoleArn: role}, []check.Candidate{{Pointer: "/0", Identity: id}})
		text := render(t, p, r)
		last := -1
		for _, index := range indices {
			pos := strings.Index(text, `      policy "`+cl.Pointer+index+`" value=`)
			if pos <= last {
				t.Fatalf("alternative order lost at %s", index)
			}
			last = pos
		}
		contains(t, text, `sub/2" value="repo:ghostid-lab/experimental:ref:refs/heads/main" match=true`, `sub/10" value="repo:ghostid-lab/experimental:ref:refs/heads/main" match=true`)
		for _, order := range []struct {
			values        []string
			first, second string
		}{
			{[]string{prod, experimental}, prod + `" match=false`, experimental + `" match=true`},
			{[]string{experimental, prod}, experimental + `" match=true`, prod + `" match=false`},
		} {
			cl.Values = []policy.Value{{Text: order.values[0], Pointer: cl.Pointer + "/0"}, {Text: order.values[1], Pointer: cl.Pointer + "/1"}}
			p.Statements[0] = st
			r = check.Evaluate(p, check.Contract{RoleArn: role}, []check.Candidate{{Pointer: "/0", Identity: id}})
			text = render(t, p, r)
			contains(t, text, `sub/0" value="`+order.first, `sub/1" value="`+order.second)
			if effect == "Allow" {
				contains(t, text, "status=violation approved=false decision=matches_trust resolution=allow_match")
			} else {
				contains(t, text, "status=not_admitted approved=false decision=does_not_match_trust resolution=explicit_deny")
			}
		}
	}
}

func TestCandidatePermutation(t *testing.T) {
	p, _ := broad()
	approved := policy.Identity{ProviderArn: provider, Aud: audience, Sub: prod}
	outside := policy.Identity{ProviderArn: provider, Aud: audience, Sub: experimental}
	for _, tc := range []struct {
		first, second             policy.Identity
		firstStatus, secondStatus string
	}{
		{approved, outside, "approved_access approved=true", "violation approved=false"},
		{outside, approved, "violation approved=false", "approved_access approved=true"},
	} {
		r := check.Evaluate(p, check.Contract{RoleArn: role, Approved: []policy.Identity{approved}}, []check.Candidate{{Pointer: "/0", Identity: tc.first}, {Pointer: "/1", Identity: tc.second}})
		text := render(t, p, r)
		contains(t, text, "status: violations_found", "counts: checked=2 approved_access=1 violations=1 not_admitted=0 indeterminate=0", `candidate "/0": status=`+tc.firstStatus, `candidate "/1": status=`+tc.secondStatus)
		sections := strings.Split(text, "\ncandidate ")
		contains(t, sections[1], "  sub: \""+tc.first.Sub+"\"")
		contains(t, sections[2], "  sub: \""+tc.second.Sub+"\"")
	}
}
